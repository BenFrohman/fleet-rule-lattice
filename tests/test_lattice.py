"""Comprehensive test suite for fleet-rule-lattice."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import io
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from fleet_rule_lattice import (
    ConflictError,
    CycleError,
    Decision,
    LatticeStore,
    Modality,
    RISKY_DOMAINS,
    RuleSource,
)
from fleet_rule_lattice.cli import main as cli_main


class TestFleetRuleLattice(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "lattice.db"
        self.store = LatticeStore(self.db_path)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_empty_lattice_defaults_to_deny_for_risky_domains(self) -> None:
        for domain in sorted(RISKY_DOMAINS):
            res = self.store.check(bot="builder-bot", action=f"{domain}.execute target=prod")
            self.assertEqual(res.decision, Decision.DENY, f'Expected DENY for risky domain {domain}')
            self.assertEqual(res.deciding_rules, ())
            self.assertIsNotNone(res.receipt_id)
        safe = self.store.check(bot="builder-bot", action="read.file path=README.md")
        self.assertEqual(safe.decision, Decision.ALLOW)

    def test_append_only_triggers_block_update_and_delete(self) -> None:
        rule, _ = self.store.add_rule(
            rule_id="R-IMMUTABLE",
            quote="Never force-push to main.",
            modality=Modality.MUST_NOT,
            action_patterns=["git.push branch=main force=true"],
            scope_domains=["git"],
        )
        conn = sqlite3.connect(str(self.db_path))
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE rules SET quote = 'altered' WHERE id = ?", (rule.id,))
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM rules WHERE id = ?", (rule.id,))
        finally:
            conn.close()

    def test_specificity_lattice_narrower_beats_broader(self) -> None:
        # Broad rule: all bots cannot push to git
        self.store.add_rule(
            rule_id="R-BROAD",
            quote="No bot may push to git repositories by default.",
            modality=Modality.MUST_NOT,
            action_patterns=["git.*"],
            scope_bots=["*"],
            scope_domains=["git"],
            given_at="2026-01-01T00:00:00Z",
        )
        # Narrower rule: release-bot may push to staging repos
        self.store.add_rule(
            rule_id="R-NARROW",
            quote="release-bot may push to staging repositories.",
            modality=Modality.MAY,
            action_patterns=["git.push repo=staging-* visibility=private"],
            scope_bots=["release-bot"],
            scope_domains=["git"],
            given_at="2026-01-01T00:00:00Z",
        )
        r1 = self.store.check(bot="release-bot", action="git.push repo=staging-api visibility=private")
        self.assertEqual(r1.decision, Decision.ALLOW)
        self.assertEqual([r.id for r in r1.deciding_rules], ["R-NARROW"])

        r2 = self.store.check(bot="release-bot", action="git.push repo=prod-api visibility=public")
        self.assertEqual(r2.decision, Decision.DENY)
        self.assertEqual([r.id for r in r2.deciding_rules], ["R-BROAD"])

        r3 = self.store.check(bot="scout-bot", action="git.push repo=staging-api visibility=private")
        self.assertEqual(r3.decision, Decision.DENY)
        self.assertEqual([r.id for r in r3.deciding_rules], ["R-BROAD"])

    def test_equal_specificity_tie_refused_and_tie_breakers(self) -> None:
        self.store.add_rule(
            rule_id="R-TIE-ALLOW",
            quote="ops-bot may deploy to staging.",
            modality=Modality.MAY,
            action_patterns=["publishing.deploy env=staging"],
            scope_bots=["ops-bot"],
            scope_domains=["publishing"],
            given_at="2026-02-01T10:00:00Z",
        )
        # Equal specificity opposing rule refused without force
        with self.assertRaises(ConflictError) as ctx:
            self.store.add_rule(
                rule_id="R-TIE-DENY",
                quote="ops-bot must not deploy to staging during freeze.",
                modality=Modality.MUST_NOT,
                action_patterns=["publishing.deploy env=staging"],
                scope_bots=["ops-bot"],
                scope_domains=["publishing"],
                given_at="2026-02-01T10:00:00Z",
            )
        self.assertEqual(ctx.exception.conflicts[0].conflict_type, "HARD_CONTRADICTION")
        self.assertIn("ops-bot may deploy to staging.", ctx.exception.conflicts[0].rule_b["quote"])

        # Force add with exact same timestamp -> fail-closed (DENY wins)
        self.store.add_rule(
            rule_id="R-TIE-DENY",
            quote="ops-bot must not deploy to staging during freeze.",
            modality=Modality.MUST_NOT,
            action_patterns=["publishing.deploy env=staging"],
            scope_bots=["ops-bot"],
            scope_domains=["publishing"],
            given_at="2026-02-01T10:00:00Z",
            force=True,
        )
        res_tie = self.store.check(bot="ops-bot", action="publishing.deploy env=staging")
        self.assertEqual(res_tie.decision, Decision.DENY)
        self.assertEqual(res_tie.tie_broken_by, "fail_closed")

        # Newer equal-specificity rule forced in -> recency wins
        self.store.add_rule(
            rule_id="R-TIE-NEWER",
            quote="Freeze lifted; ops-bot may deploy to staging again.",
            modality=Modality.MAY,
            action_patterns=["publishing.deploy env=staging"],
            scope_bots=["ops-bot"],
            scope_domains=["publishing"],
            given_at="2026-02-02T10:00:00Z",
            force=True,
        )
        res_rec = self.store.check(bot="ops-bot", action="publishing.deploy env=staging")
        self.assertEqual(res_rec.decision, Decision.ALLOW)
        self.assertEqual(res_rec.tie_broken_by, "recency")
        self.assertEqual([r.id for r in res_rec.deciding_rules], ["R-TIE-NEWER"])

    def test_supersession_cycles_rejected_even_with_force(self) -> None:
        # Self cycle
        with self.assertRaises(CycleError):
            self.store.add_rule(
                rule_id="R-SELF",
                quote="Self-referencing rule.",
                modality=Modality.MAY,
                action_patterns=["git.push"],
                supersedes=["R-SELF"],
                force=True,
            )
        # 3-node cycle: R-A -> R-B -> R-C -> R-A
        self.store.add_rule(
            rule_id="R-A",
            quote="Rule A supersedes R-B.",
            modality=Modality.MAY,
            action_patterns=["git.tag"],
            supersedes=["R-B"],
        )
        self.store.add_rule(
            rule_id="R-B",
            quote="Rule B supersedes R-C.",
            modality=Modality.MAY,
            action_patterns=["git.tag"],
            supersedes=["R-C"],
        )
        with self.assertRaises(CycleError) as ctx:
            self.store.add_rule(
                rule_id="R-C",
                quote="Rule C tries to supersede R-A.",
                modality=Modality.MAY,
                action_patterns=["git.tag"],
                supersedes=["R-A"],
                force=True,
            )
        self.assertIn("R-C", ctx.exception.cycle)
        self.assertIn("R-A", ctx.exception.cycle)

    def test_expired_rule_stops_applying(self) -> None:
        self.store.add_rule(
            rule_id="R-TEMP",
            quote="Allow temporary spend up to $25 during launch week.",
            modality=Modality.MAY,
            action_patterns=["money.spend tier=small"],
            scope_domains=["money"],
            given_at="2026-03-01T00:00:00Z",
            expires_at="2026-03-08T00:00:00Z",
        )
        before = self.store.check(bot="treasury-bot", action="money.spend tier=small", at="2026-03-05T12:00:00Z")
        self.assertEqual(before.decision, Decision.ALLOW)
        after = self.store.check(bot="treasury-bot", action="money.spend tier=small", at="2026-03-09T00:00:00Z")
        self.assertEqual(after.decision, Decision.DENY)

    def test_relayed_vs_direct_owner_conflict_and_authority(self) -> None:
        self.store.add_rule(
            rule_id="R-DIRECT",
            quote="All external posts require my explicit approval.",
            modality=Modality.REQUIRES_APPROVAL,
            action_patterns=["posting.publish *"],
            scope_domains=["posting"],
            source=RuleSource.OWNER,
            given_at="2026-04-01T00:00:00Z",
        )
        # Relayed rule trying to allow without approval -> refused as RELAYED_VS_DIRECT
        with self.assertRaises(ConflictError) as ctx:
            self.store.add_rule(
                rule_id="R-RELAYED",
                quote="Owner said scout-bot can auto-publish updates.",
                modality=Modality.MAY,
                action_patterns=["posting.publish channel=status"],
                scope_bots=["scout-bot"],
                scope_domains=["posting"],
                source=RuleSource.RELAYED,
                relayed_by="helper-bot",
                given_at="2026-04-02T00:00:00Z",
            )
        self.assertEqual(ctx.exception.conflicts[0].conflict_type, "RELAYED_VS_DIRECT")
        self.assertEqual(ctx.exception.conflicts[0].severity, "hard")

        # Even if forced in, direct owner rule still outranks narrower relayed rule
        self.store.add_rule(
            rule_id="R-RELAYED",
            quote="Owner said scout-bot can auto-publish updates.",
            modality=Modality.MAY,
            action_patterns=["posting.publish channel=status"],
            scope_bots=["scout-bot"],
            scope_domains=["posting"],
            source=RuleSource.RELAYED,
            relayed_by="helper-bot",
            given_at="2026-04-02T00:00:00Z",
            force=True,
        )
        res = self.store.check(bot="scout-bot", action="posting.publish channel=status")
        self.assertEqual(res.decision, Decision.NEEDS_APPROVAL)
        self.assertEqual([r.id for r in res.deciding_rules], ["R-DIRECT"])

    def test_tampered_receipt_detected_by_audit(self) -> None:
        self.store.add_rule(
            rule_id="R-GIT",
            quote="Private pushes are allowed for builder-bot.",
            modality=Modality.MAY,
            action_patterns=["git.push visibility=private"],
            scope_bots=["builder-bot"],
            scope_domains=["git"],
        )
        r1 = self.store.check(bot="builder-bot", action="git.push repo=demo visibility=private")
        r2 = self.store.check(bot="builder-bot", action="git.push repo=demo visibility=public")
        self.assertEqual(r1.decision, Decision.ALLOW)
        self.assertEqual(r2.decision, Decision.DENY)

        clean = self.store.verify_audit_chain()
        self.assertTrue(clean['valid'])
        self.assertEqual(clean['receipts_checked'], 2)

        # Query audit by action and by rule
        by_action = self.store.audit_by_action("repo=demo")
        self.assertEqual(len(by_action), 2)
        by_rule = self.store.audit_by_rule("R-GIT")
        self.assertEqual(len(by_rule), 1)
        self.assertEqual(by_rule[0].receipt_id, r1.receipt_id)

        # Tamper directly with receipt #2 decision in SQLite
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.execute("UPDATE receipts SET decision = 'ALLOW' WHERE seq = 2")
            conn.commit()
        finally:
            conn.close()

        tampered = self.store.verify_audit_chain()
        self.assertFalse(tampered['valid'])
        self.assertTrue(any('tampered' in e.lower() or 'mismatch' in e.lower() for e in tampered['errors']))

    def test_ten_concurrent_writers_produce_valid_hash_chain(self) -> None:
        def worker(idx: int) -> None:
            local_store = LatticeStore(self.db_path)
            local_store.add_rule(
                rule_id=f"R-CONC-{idx:02d}",
                quote=f"Worker {idx} may read workspace files.",
                modality=Modality.MAY,
                action_patterns=[f"local.task worker={idx}"],
                scope_bots=[f"bot-{idx}"],
                scope_domains=["local"],
            )
            for step in range(5):
                res = local_store.check(bot=f"bot-{idx}", action=f"local.task worker={idx} step={step}")
                self.assertEqual(res.decision, Decision.ALLOW)

        with ThreadPoolExecutor(max_workers=10) as pool:
            futures = [pool.submit(worker, i) for i in range(10)]
            for fut in futures:
                fut.result()

        audit = self.store.verify_audit_chain()
        self.assertTrue(audit['valid'], audit['errors'])
        self.assertEqual(audit['rules_checked'], 10)
        self.assertEqual(audit['receipts_checked'], 50)

    def test_unicode_rules_actions_export_and_audit(self) -> None:
        self.store.add_rule(
            rule_id="R-UNI-01",
            quote="禁止在未经批准的情况下发布 — café naïve 🚀",
            modality=Modality.REQUIRES_APPROVAL,
            action_patterns=["publishing.release label=café-*"],
            scope_bots=["bot-東京"],
            scope_domains=["publishing"],
        )
        res = self.store.check(bot="bot-東京", action="publishing.release label=café-🚀")
        self.assertEqual(res.decision, Decision.NEEDS_APPROVAL)
        brief = self.store.export_brief(bot="bot-東京")
        self.assertIn("禁止在未经批准的情况下发布 — café naïve 🚀", brief)
        audit = self.store.verify_audit_chain()
        self.assertTrue(audit['valid'])

    def test_retroactive_diff_flip(self) -> None:
        self.store.add_rule(
            rule_id="R-OLD",
            quote="builder-bot may push public repos.",
            modality=Modality.MAY,
            action_patterns=["git.push visibility=public"],
            scope_bots=["builder-bot"],
            scope_domains=["git"],
            given_at="2026-05-01T00:00:00Z",
        )
        rcpt = self.store.check(
            bot="builder-bot",
            action="git.push repo=open-tool visibility=public",
            at="2026-05-02T12:00:00Z",
        )
        self.assertEqual(rcpt.decision, Decision.ALLOW)

        # Tighten policy via supersession
        self.store.add_rule(
            rule_id="R-NEW",
            quote="Public git pushes now require explicit owner approval.",
            modality=Modality.REQUIRES_APPROVAL,
            action_patterns=["git.push visibility=public"],
            scope_bots=["builder-bot"],
            scope_domains=["git"],
            given_at="2026-05-10T00:00:00Z",
            supersedes=["R-OLD"],
        )

        diff = self.store.diff(since="2026-05-05T00:00:00Z", at="2026-05-11T00:00:00Z")
        self.assertEqual(diff.total_receipts_checked, 1)
        self.assertEqual(len(diff.flipped_receipts), 1)
        flip = diff.flipped_receipts[0]
        self.assertEqual(flip['receipt_id'], rcpt.receipt_id)
        self.assertEqual(flip['old_decision'], 'ALLOW')
        self.assertEqual(flip['new_decision'], 'NEEDS_APPROVAL')
        self.assertEqual(flip['new_rule_ids'], ['R-NEW'])

    def test_cli_exit_codes_and_json(self) -> None:
        def run_cli(argv: list[str]) -> tuple[int, str, str]:
            out = io.StringIO()
            err = io.StringIO()
            with patch("sys.stdout", out), patch("sys.stderr", err):
                code = cli_main(["--db", str(self.db_path), "--json"] + argv)
            return code, out.getvalue(), err.getvalue()

        code, out, _ = run_cli(["init"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["status"], "ok")

        # Empty lattice risky domain -> exit 3 (DENY)
        code, out, _ = run_cli(["check", "--bot", "ops-bot", "--action", "deletion.drop table=users"])
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(out)["decision"], "DENY")

        # Add REQUIRES_APPROVAL rule -> exit 2
        code, _, _ = run_cli([
            "add", "--id", "R-DEL",
            "--quote", "Table drops require owner approval.",
            "--modality", "REQUIRES_APPROVAL",
            "--pattern", "deletion.drop *",
            "--domains", "deletion",
        ])
        self.assertEqual(code, 0)
        code, out, _ = run_cli(["check", "--bot", "ops-bot", "--action", "deletion.drop table=users"])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)["decision"], "NEEDS_APPROVAL")

        # Audit verify -> exit 0
        code, out, _ = run_cli(["audit", "--verify"])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["valid"])



    def test_incomparable_specificity_tie_and_transitive_supersession(self) -> None:
        # Rule 1: specific bot, wildcard domain/pattern
        self.store.add_rule(
            rule_id="R-BOT-SPEC",
            quote="bot-x may do anything in git.",
            modality=Modality.MAY,
            action_patterns=["*"],
            scope_bots=["bot-x"],
            scope_domains=["*"],
            given_at="2026-06-01T00:00:00Z",
        )
        # Rule 2: wildcard bot, specific domain+pattern (incomparable in product partial order)
        with self.assertRaises(ConflictError):
            self.store.add_rule(
                rule_id="R-DOM-SPEC",
                quote="No bot may delete production repos.",
                modality=Modality.MUST_NOT,
                action_patterns=["git.delete env=prod"],
                scope_bots=["*"],
                scope_domains=["git"],
                given_at="2026-06-02T00:00:00Z",
            )
        # Force add newer rule -> recency resolves incomparable tie
        self.store.add_rule(
            rule_id="R-DOM-SPEC",
            quote="No bot may delete production repos.",
            modality=Modality.MUST_NOT,
            action_patterns=["git.delete env=prod"],
            scope_bots=["*"],
            scope_domains=["git"],
            given_at="2026-06-02T00:00:00Z",
            force=True,
        )
        res = self.store.check(bot="bot-x", action="git.delete env=prod")
        self.assertEqual(res.decision, Decision.DENY)
        self.assertEqual(res.tie_broken_by, "recency")

        # Transitive supersession: R-3 supersedes R-DOM-SPEC
        self.store.add_rule(
            rule_id="R-3",
            quote="Production repo deletes require approval.",
            modality=Modality.REQUIRES_APPROVAL,
            action_patterns=["git.delete env=prod"],
            scope_bots=["*"],
            scope_domains=["git"],
            given_at="2026-06-03T00:00:00Z",
            supersedes=["R-DOM-SPEC"],
            force=True,
        )
        res2 = self.store.check(bot="bot-x", action="git.delete env=prod")
        self.assertEqual(res2.decision, Decision.NEEDS_APPROVAL)
        self.assertEqual([r.id for r in res2.deciding_rules], ["R-3"])

    def test_export_excludes_superseded_expired_and_other_bots(self) -> None:
        self.store.add_rule(
            rule_id="R-KEEP",
            quote="Keep this active rule for scout-bot.",
            modality=Modality.MUST,
            action_patterns=["read.docs *"],
            scope_bots=["scout-bot"],
            scope_domains=["read"],
            given_at="2026-01-01T00:00:00Z",
        )
        self.store.add_rule(
            rule_id="R-OTHER-BOT",
            quote="Only for builder-bot.",
            modality=Modality.MUST_NOT,
            action_patterns=["git.push *"],
            scope_bots=["builder-bot"],
            scope_domains=["git"],
            given_at="2026-01-01T00:00:00Z",
        )
        self.store.add_rule(
            rule_id="R-EXPIRED",
            quote="Already expired rule.",
            modality=Modality.MAY,
            action_patterns=["local.run"],
            scope_bots=["*"],
            scope_domains=["local"],
            given_at="2026-01-01T00:00:00Z",
            expires_at="2026-01-02T00:00:00Z",
        )
        brief = self.store.export_brief(bot="scout-bot", at="2026-01-10T00:00:00Z")
        self.assertIn("R-KEEP", brief)
        self.assertNotIn("R-OTHER-BOT", brief)
        self.assertNotIn("R-EXPIRED", brief)

    def test_tampered_prev_hash_detected_by_audit(self) -> None:
        self.store.check(bot="ops-bot", action="read.file path=a")
        self.store.check(bot="ops-bot", action="read.file path=b")
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.execute("UPDATE receipts SET prev_hash = '0000deadbeef' WHERE seq = 2")
            conn.commit()
        finally:
            conn.close()
        rep = self.store.verify_audit_chain()
        self.assertFalse(rep['valid'])
        self.assertTrue(any('prev_hash' in e for e in rep['errors']))

    def test_cli_list_conflicts_diff_export(self) -> None:
        def run_cli(argv: list[str]) -> tuple[int, str, str]:
            out = io.StringIO()
            err = io.StringIO()
            with patch("sys.stdout", out), patch("sys.stderr", err):
                code = cli_main(["--db", str(self.db_path), "--json"] + argv)
            return code, out.getvalue(), err.getvalue()

        code, _, _ = run_cli([
            "add", "--id", "R-C1", "--quote", "Allow staging push.",
            "--modality", "MAY", "--pattern", "git.push env=staging",
            "--bots", "ops-bot", "--domains", "git", "--given-at", "2026-01-01T00:00:00Z",
        ])
        self.assertEqual(code, 0)
        code, out, _ = run_cli(["list", "--active-only"])
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)), 1)
        code, out, _ = run_cli(["conflicts"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), [])
        code, out, _ = run_cli(["export", "--bot", "ops-bot"])
        self.assertEqual(code, 0)
        self.assertIn("Allow staging push.", json.loads(out)["markdown"])
        code, out, _ = run_cli(["diff", "--since", "2026-01-01"])
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)["rules_added"]), 1)

if __name__ == "__main__":
    unittest.main()
