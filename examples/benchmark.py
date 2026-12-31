#!/usr/bin/env python3
"""Reproducible performance benchmark for fleet-rule-lattice."""

from __future__ import annotations

import json
from pathlib import Path
import statistics
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from fleet_rule_lattice import ConflictError, LatticeStore, Modality


def seed_rules(store: LatticeStore, count: int) -> None:
    # Seed synthetic rules across 20 bots and 8 domains using bulk insert for fast setup
    domains = ['git', 'posting', 'money', 'publishing', 'deletion', 'email', 'shell', 'local']
    conn = store._connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        from fleet_rule_lattice.models import compute_rule_hash
        rule_rows = []
        idx_rows = []
        for i in range(count):
            rid = f'R-BENCH-{i:05d}'
            bot = f'bot-{i % 20:02d}'
            dom = domains[i % len(domains)]
            pat = f'{dom}.op_{i % 50} target=svc-{i}'
            quote = f'Synthetic policy #{i} for {bot} on {dom}.'
            given = '2026-01-01T00:00:00.000000Z'
            th = compute_rule_hash(
                rule_id=rid, quote=quote, given_at=given, source='owner', relayed_by=None,
                scope_bots=[bot], scope_domains=[dom], modality='MAY',
                action_patterns=[pat], supersedes=[], expires_at=None,
            )
            rule_rows.append((
                rid, quote, given, given, 'owner', None,
                json.dumps([bot]), json.dumps([dom]), "MAY",
                json.dumps([pat]), "[]", None, th,
            ))
            idx_rows.append((rid, bot, dom))
        conn.executemany(
            "INSERT INTO rules VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            rule_rows,
        )
        conn.executemany(
            "INSERT INTO rule_index VALUES (?,?,?)",
            idx_rows,
        )
        conn.execute("COMMIT")
    finally:
        conn.close()


def measure_check_latency(count: int, trials: int = 50) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        store = LatticeStore(Path(tmp) / f'bench_{count}.db')
        seed_rules(store, count)
        # Warmup
        store.check(bot='bot-05', action='git.op_5 target=svc-5', write_receipt=False)
        times_ro = []
        times_rw = []
        for t in range(trials):
            t0 = time.perf_counter()
            store.check(bot='bot-05', action='git.op_5 target=svc-5', write_receipt=False)
            times_ro.append((time.perf_counter() - t0) * 1000.0)
            t1 = time.perf_counter()
            store.check(bot='bot-05', action='git.op_5 target=svc-5', write_receipt=True)
            times_rw.append((time.perf_counter() - t1) * 1000.0)

        # Conflict detection latency on add against populated store
        c_times = []
        for t in range(20):
            t0 = time.perf_counter()
            try:
                store.add_rule(
                    rule_id=f'R-CONFLICT-{t}',
                    quote='Conflicting rule test.',
                    modality=Modality.MUST_NOT,
                    action_patterns=['git.op_0 target=svc-0'],
                    scope_bots=['bot-00'],
                    scope_domains=['git'],
                )
            except ConflictError:
                pass
            c_times.append((time.perf_counter() - t0) * 1000.0)

        return {
            'rule_count': count,
            'check_no_receipt_median_ms': round(statistics.median(times_ro), 3),
            'check_with_receipt_median_ms': round(statistics.median(times_rw), 3),
            'conflict_detect_median_ms': round(statistics.median(c_times), 3),
        }


def measure_audit_10k_receipts() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        store = LatticeStore(Path(tmp) / 'bench_receipts.db')
        store.add_rule(
            rule_id='R-AUDIT-1',
            quote='Allow local bench actions.',
            modality=Modality.MAY,
            action_patterns=['local.bench *'],
            scope_domains=['local'],
        )
        # Bulk-insert 10,000 validly hash-chained receipts
        from fleet_rule_lattice.models import compute_receipt_hash
        rule = store.list_rules()[0]
        conn = store._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            prev = 'GENESIS'
            rows = []
            rids = [rule.id]
            rhashes = {rule.id: rule.text_hash}
            rids_json = json.dumps(rids)
            rhashes_json = json.dumps(rhashes, sort_keys=True)
            for seq in range(1, 10001):
                rcpt_id = f'rcpt-{seq:012d}'
                ts = '2026-01-01T00:00:00.000000Z'
                act = f'local.bench step={seq}'
                reason = 'Decided by lattice maximal rule(s): R-AUDIT-1.'
                h = compute_receipt_hash(seq, rcpt_id, ts, 'bench-bot', act, 'ALLOW', reason, rids, rhashes, prev)
                rows.append((seq, rcpt_id, ts, 'bench-bot', act, 'ALLOW', reason, rids_json, rhashes_json, prev, h))
                prev = h
            conn.executemany('INSERT INTO receipts VALUES (?,?,?,?,?,?,?,?,?,?,?)', rows)
            conn.execute("COMMIT")
        finally:
            conn.close()

        t0 = time.perf_counter()
        rep = store.verify_audit_chain()
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        assert rep['valid'] and rep['receipts_checked'] == 10000
        return {
            'receipts_verified': rep['receipts_checked'],
            'audit_verify_ms': elapsed_ms,
            'valid': rep['valid'],
        }


def main() -> None:
    b1k = measure_check_latency(1000)
    b10k = measure_check_latency(10000)
    aud = measure_audit_10k_receipts()
    out = {'bench_1k': b1k, 'bench_10k': b10k, 'audit_10k': aud}
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
