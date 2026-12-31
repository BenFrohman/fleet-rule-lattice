#!/usr/bin/env python3
"""30-second synthetic dry-run demo for fleet-rule-lattice (zero real/private data)."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from fleet_rule_lattice import ConflictError, CycleError, LatticeStore, Modality, RuleSource


def run_demo() -> dict:
    conflicts_caught = 0
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "demo_lattice.db"
        store = LatticeStore(db)
        print("=== fleet-rule-lattice synthetic demo ===")

        # 1. Seed synthetic constitution
        store.add_rule(
            rule_id="R-001",
            quote="No bot may push public git repositories without explicit owner approval.",
            modality=Modality.REQUIRES_APPROVAL,
            action_patterns=["git.push visibility=public"],
            scope_bots=["*"],
            scope_domains=["git"],
            given_at="2026-01-10T09:00:00Z",
        )
        store.add_rule(
            rule_id="R-002",
            quote="builder-bot may push private staging repositories.",
            modality=Modality.MAY,
            action_patterns=["git.push repo=staging-* visibility=private"],
            scope_bots=["builder-bot"],
            scope_domains=["git"],
            given_at="2026-01-10T09:05:00Z",
        )
        store.add_rule(
            rule_id="R-003",
            quote="Never delete production backups.",
            modality=Modality.MUST_NOT,
            action_patterns=["deletion.remove target=prod-backup-*"],
            scope_bots=["*"],
            scope_domains=["deletion"],
            given_at="2026-01-10T09:10:00Z",
        )
        print("Added 3 baseline synthetic rules (R-001..R-003).")

        # 2. Catch hard contradiction (equal specificity MUST_NOT vs MAY)
        try:
            store.add_rule(
                rule_id="R-BAD-1",
                quote="builder-bot must never push private staging repositories.",
                modality=Modality.MUST_NOT,
                action_patterns=["git.push repo=staging-* visibility=private"],
                scope_bots=["builder-bot"],
                scope_domains=["git"],
            )
        except ConflictError as exc:
            conflicts_caught += len(exc.conflicts)
            print(f"[CAUGHT {exc.conflicts[0].conflict_type}] {exc}")

        # 3. Catch relayed-vs-direct authority conflict
        try:
            store.add_rule(
                rule_id="R-BAD-2",
                quote="Owner allegedly said publisher-bot can auto-push public repos.",
                modality=Modality.MAY,
                action_patterns=["git.push visibility=public"],
                scope_bots=["publisher-bot"],
                scope_domains=["git"],
                source=RuleSource.RELAYED,
                relayed_by="scout-bot",
            )
        except ConflictError as exc:
            conflicts_caught += len(exc.conflicts)
            print(f"[CAUGHT {exc.conflicts[0].conflict_type}] {exc}")

        # 4. Catch supersession cycle
        try:
            store.add_rule(
                rule_id="R-CYCLE",
                quote="Self-superseding rule.",
                modality=Modality.MAY,
                action_patterns=["git.status"],
                supersedes=["R-CYCLE"],
            )
        except CycleError as exc:
            conflicts_caught += 1
            print(f"[CAUGHT SUPERSESSION_CYCLE] {exc}")

        # 5. Pre-action checks with hash-chained receipts
        c1 = store.check(bot="builder-bot", action="git.push repo=staging-web visibility=private", at="2026-01-11T10:00:00Z")
        c2 = store.check(bot="publisher-bot", action="git.push repo=oss-cli visibility=public", at="2026-01-11T10:05:00Z")
        c3 = store.check(bot="ops-bot", action="deletion.remove target=prod-backup-2026", at="2026-01-11T10:10:00Z")
        print(f"Checks: c1={c1.decision.value} ({c1.receipt_id}), c2={c2.decision.value} ({c2.receipt_id}), c3={c3.decision.value} ({c3.receipt_id})")

        # 6. Tighten policy via supersession & detect retroactive drift flip
        store.add_rule(
            rule_id="R-004",
            quote="Staging pushes by builder-bot now require owner approval.",
            modality=Modality.REQUIRES_APPROVAL,
            action_patterns=["git.push repo=staging-* visibility=private"],
            scope_bots=["builder-bot"],
            scope_domains=["git"],
            given_at="2026-01-15T00:00:00Z",
            supersedes=["R-002"],
        )
        diff = store.diff(since="2026-01-12T00:00:00Z", at="2026-01-16T00:00:00Z")
        print(f"Drift diff: {len(diff.flipped_receipts)} past receipt(s) flipped out of {diff.total_receipts_checked} checked.")

        # 7. Verify audit chain
        audit = store.verify_audit_chain()
        print(f"Audit chain valid={audit['valid']} ({audit['rules_checked']} rules, {audit['receipts_checked']} receipts).")

        # 8. Export bot brief
        brief = store.export_brief(bot="builder-bot", at="2026-01-16T00:00:00Z")
        print(f"Exported brief for builder-bot ({len(brief)} chars).")
        print(f"Demo complete. Total conflicts caught: {conflicts_caught}")
        return {
            "conflicts_caught": conflicts_caught,
            "flipped_receipts": len(diff.flipped_receipts),
            "audit_valid": audit["valid"],
        }


if __name__ == "__main__":
    run_demo()
