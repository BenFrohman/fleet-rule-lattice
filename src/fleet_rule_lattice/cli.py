"""Command-line interface for fleet-rule-lattice."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from .models import DECISION_EXIT_CODE, Modality, RuleSource
from .store import ConflictError, CycleError, LatticeStore


DEFAULT_DB_ENV = "LATTICE_DB"
DEFAULT_DB_PATH = "lattice.db"


def _csv_list(val: str) -> List[str]:
    return [x.strip() for x in val.split(",") if x.strip()]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lattice",
        description="Typed, checkable rule lattice with provenance and hash-chained receipts for AI agent fleets.",
    )
    parser.add_argument(
        "--db",
        default=os.environ.get(DEFAULT_DB_ENV, DEFAULT_DB_PATH),
        help="Path to SQLite lattice database (default: $LATTICE_DB or lattice.db)",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="Initialize an empty SQLite WAL lattice database")

    p_add = sub.add_parser("add", help="Append a rule with provenance and run conflict detection")
    p_add.add_argument("--id", dest="rule_id", default=None, help="Optional explicit rule ID")
    p_add.add_argument("--quote", required=True, help="Verbatim owner quote")
    p_add.add_argument("--modality", required=True, choices=[m.value for m in Modality])
    p_add.add_argument(
        "--pattern",
        action="append",
        required=True,
        dest="patterns",
        help="Action pattern (repeatable), e.g. 'git.push visibility=public'",
    )
    p_add.add_argument("--bots", default="*", help="Comma-separated bot names or '*'")
    p_add.add_argument("--domains", default="*", help="Comma-separated domains or '*'")
    p_add.add_argument("--source", default="owner", choices=[s.value for s in RuleSource])
    p_add.add_argument("--relayed-by", default=None, help="Bot name if --source relayed")
    p_add.add_argument("--given-at", default=None, help="ISO-8601 timestamp when owner gave the rule")
    p_add.add_argument("--supersedes", default="", help="Comma-separated rule IDs superseded by this rule")
    p_add.add_argument("--expires-at", default=None, help="Optional ISO-8601 expiry timestamp")
    p_add.add_argument("--force", action="store_true", help="Override unresolved hard conflicts")

    p_list = sub.add_parser("list", help="List rules in the lattice")
    p_list.add_argument("--active-only", action="store_true", help="Show only active, non-superseded rules")
    p_list.add_argument("--at", default=None, help="Evaluate active status as of ISO-8601 timestamp")

    p_conf = sub.add_parser("conflicts", help="Scan active rules for unresolved conflicts")
    p_conf.add_argument("--at", default=None, help="Evaluate conflicts as of ISO-8601 timestamp")

    p_check = sub.add_parser("check", help="Run a pre-action check (exit 0=ALLOW, 2=NEEDS_APPROVAL, 3=DENY)")
    p_check.add_argument("--bot", required=True, help="Bot name requesting the action")
    p_check.add_argument("--action", required=True, help="Action string, e.g. 'git.push repo=foo visibility=public'")
    p_check.add_argument("--at", default=None, help="Evaluate as of ISO-8601 timestamp")
    p_check.add_argument("--no-receipt", action="store_true", help="Dry-run without writing a receipt")

    p_audit = sub.add_parser("audit", help="Verify hash-chained receipts or query authorizations")
    p_audit.add_argument("--verify", action="store_true", help="Verify full rule and receipt hash chain")
    p_audit.add_argument("--action", default=None, help="Find receipts matching an action substring")
    p_audit.add_argument("--rule", default=None, help="Find receipts decided by a specific rule ID")

    p_diff = sub.add_parser("diff", help="Show rule drift and retroactive receipt flips since a date")
    p_diff.add_argument("--since", required=True, help="ISO-8601 date or timestamp")
    p_diff.add_argument("--at", default=None, help="Evaluate current state as of ISO-8601 timestamp")

    p_exp = sub.add_parser("export", help="Compile active effective rules for one bot into a Markdown brief")
    p_exp.add_argument("--bot", required=True, help="Target bot name")
    p_exp.add_argument("--at", default=None, help="Evaluate as of ISO-8601 timestamp")
    p_exp.add_argument("--out", default=None, help="Optional output file path")

    return parser


def _print_conflicts(conflicts: list, stream=sys.stderr) -> None:
    for c in conflicts:
        d = c.to_dict() if hasattr(c, "to_dict") else c
        print(
            f"[{d['severity'].upper()} {d['conflict_type']}] {d['rule_a']['id']} vs {d['rule_b']['id']}",
            file=stream,
        )
        ra = d['rule_a']
        rb = d['rule_b']
        ov = d['overlap']
        print(f'  Rule A ({ra["id"]}, {ra["modality"]}, {ra["source"]}): "{ra["quote"]}"', file=stream)
        print(f'  Rule B ({rb["id"]}, {rb["modality"]}, {rb["source"]}): "{rb["quote"]}"', file=stream)
        print(f"  Overlap: bots={ov['bots']} domains={ov['domains']} patterns={ov['patterns']}", file=stream)
        print(f"  Resolve: {d['resolution_hint']}", file=stream)


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    store = LatticeStore(args.db)

    if args.command == "init":
        if args.as_json:
            print(json.dumps({"status": "ok", "db": str(store.db_path)}))
        else:
            print(f"Initialized rule lattice at {store.db_path}")
        return 0

    if args.command == "add":
        try:
            rule, conflicts = store.add_rule(
                rule_id=args.rule_id,
                quote=args.quote,
                modality=args.modality,
                action_patterns=args.patterns,
                scope_bots=_csv_list(args.bots),
                scope_domains=_csv_list(args.domains),
                source=args.source,
                relayed_by=args.relayed_by,
                given_at=args.given_at,
                supersedes=_csv_list(args.supersedes) if args.supersedes else [],
                expires_at=args.expires_at,
                force=args.force,
            )
        except CycleError as exc:
            if args.as_json:
                print(json.dumps({"error": "SUPERSESSION_CYCLE", "message": str(exc), "cycle": exc.cycle}, ensure_ascii=False))
            else:
                print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        except ConflictError as exc:
            if args.as_json:
                print(
                    json.dumps(
                        {
                            "error": "CONFLICT",
                            "message": str(exc),
                            "conflicts": [c.to_dict() for c in exc.conflicts],
                        },
                        ensure_ascii=False,
                    )
                )
            else:
                print(f"REFUSED: {exc}", file=sys.stderr)
                _print_conflicts(exc.conflicts, stream=sys.stderr)
            return 1
        except ValueError as exc:
            if args.as_json:
                print(json.dumps({"error": "VALUE_ERROR", "message": str(exc)}, ensure_ascii=False))
            else:
                print(f"ERROR: {exc}", file=sys.stderr)
            return 1

        if args.as_json:
            print(
                json.dumps(
                    {"rule": rule.to_dict(), "conflicts": [c.to_dict() for c in conflicts]},
                    ensure_ascii=False,
                )
            )
        else:
            print(f"Added {rule.id} [{rule.modality.value}] hash={rule.text_hash[:12]}")
            if conflicts:
                _print_conflicts(conflicts, stream=sys.stderr)
        return 0

    if args.command == "list":
        rules = store.list_rules(active_only=args.active_only, at=args.at)
        if args.as_json:
            print(json.dumps([r.to_dict() for r in rules], ensure_ascii=False))
        else:
            for r in rules:
                prov = "owner" if r.source == RuleSource.OWNER else f"relayed:{r.relayed_by}"
                bots_s = ",".join(r.scope_bots)
                doms_s = ",".join(r.scope_domains)
                print(f'{r.id}  {r.modality.value:<17}  {prov:<16}  bots={bots_s}  domains={doms_s}  "{r.quote}"')
        return 0

    if args.command == "conflicts":
        conflicts = store.detect_all_conflicts(at=args.at)
        if args.as_json:
            print(json.dumps([c.to_dict() for c in conflicts], ensure_ascii=False))
        else:
            if not conflicts:
                print("No active conflicts detected.")
            else:
                _print_conflicts(conflicts, stream=sys.stdout)
        return 0 if not conflicts else 2

    if args.command == "check":
        res = store.check(
            bot=args.bot,
            action=args.action,
            at=args.at,
            write_receipt=not args.no_receipt,
        )
        if args.as_json:
            print(json.dumps(res.to_dict(), ensure_ascii=False))
        else:
            print(f"{res.decision.value}  bot={res.bot}  action={res.action}")
            print(f"  Reason: {res.reason}")
            for r in res.deciding_rules:
                print(f'  Rule {r.id} [{r.modality.value}, {r.source.value}, {r.given_at[:10]}]: "{r.quote}"')
            if res.receipt_id:
                print(f"  Receipt: {res.receipt_id} (sha256={res.receipt_hash[:16]}...)")
        return DECISION_EXIT_CODE[res.decision]

    if args.command == "audit":
        if args.action:
            rcpts = store.audit_by_action(args.action)
            if args.as_json:
                print(json.dumps([r.to_dict() for r in rcpts], ensure_ascii=False))
            else:
                for r in rcpts:
                    print(f"#{r.seq} {r.receipt_id} {r.decision.value:<14} bot={r.bot} rules={list(r.rule_ids)} action={r.action}")
            return 0
        if args.rule:
            rcpts = store.audit_by_rule(args.rule)
            if args.as_json:
                print(json.dumps([r.to_dict() for r in rcpts], ensure_ascii=False))
            else:
                for r in rcpts:
                    print(f"#{r.seq} {r.receipt_id} {r.decision.value:<14} bot={r.bot} action={r.action}")
            return 0
        report = store.verify_audit_chain()
        if args.as_json:
            print(json.dumps(report, ensure_ascii=False))
        else:
            status = "PASS" if report["valid"] else "FAIL"
            print(f"AUDIT {status}: {report['rules_checked']} rules, {report['receipts_checked']} receipts verified.")
            for err in report["errors"]:
                print(f"  ERROR: {err}", file=sys.stderr)
        return 0 if report["valid"] else 1

    if args.command == "diff":
        rep = store.diff(since=args.since, at=args.at)
        if args.as_json:
            print(json.dumps(rep.to_dict(), ensure_ascii=False))
        else:
            print(f"Drift since {rep.since} (evaluated at {rep.evaluated_at}):")
            print(f"  Rules added:      {len(rep.rules_added)}")
            print(f"  Rules expired:    {len(rep.rules_expired)}")
            print(f"  Rules superseded: {len(rep.rules_superseded)}")
            print(f"  Receipts checked: {rep.total_receipts_checked}")
            print(f"  Flipped receipts: {len(rep.flipped_receipts)}")
            for f in rep.flipped_receipts:
                print(
                    f"    FLIP #{f['seq']} {f['receipt_id']} bot={f['bot']} action='{f['action']}': "
                    f"{f['old_decision']} ({f['old_rule_ids']}) -> {f['new_decision']} ({f['new_rule_ids']})"
                )
        return 0

    if args.command == "export":
        md = store.export_brief(bot=args.bot, at=args.at)
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(md)
            if args.as_json:
                print(json.dumps({"bot": args.bot, "out": args.out, "bytes": len(md.encode("utf-8"))}))
            else:
                print(f"Exported brief for {args.bot} to {args.out}")
        else:
            if args.as_json:
                print(json.dumps({"bot": args.bot, "markdown": md}, ensure_ascii=False))
            else:
                print(md)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
