"""SQLite WAL-backed append-only rule lattice store with hash-chained receipts."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
import uuid

from .models import (
    Conflict,
    Decision,
    DecisionResult,
    DiffReport,
    MODALITY_FAIL_CLOSED_RANK,
    MODALITY_TO_DECISION,
    Modality,
    RISKY_DOMAINS,
    Receipt,
    Rule,
    RuleSource,
    compute_receipt_hash,
    compute_rule_hash,
)
from .patterns import (
    ParsedPattern,
    best_matching_pattern_spec,
    parse_action,
    parse_pattern,
    pattern_narrows,
    patterns_overlap,
    scope_overlap,
    scope_specificity,
    scope_subset,
    tuple_dominates,
)


class CycleError(ValueError):
    """Raised when adding a rule would introduce a supersession cycle."""

    def __init__(self, message: str, cycle: Sequence[str]):
        super().__init__(message)
        self.cycle = list(cycle)


class ConflictError(ValueError):
    """Raised when adding a rule triggers unresolved hard conflicts without force=True."""

    def __init__(self, message: str, conflicts: Sequence[Conflict]):
        super().__init__(message)
        self.conflicts = list(conflicts)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def normalize_iso(ts: Optional[str]) -> Optional[str]:
    """Normalize ISO-8601 date/timestamp to comparable UTC string."""
    if ts is None:
        return None
    s = ts.strip()
    if not s:
        return None
    if len(s) == 10 and s[4] == "-" and s[7] == "-":
        return f"{s}T00:00:00.000000Z"
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS rules (
    id TEXT PRIMARY KEY,
    quote TEXT NOT NULL,
    given_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('owner', 'relayed')),
    relayed_by TEXT,
    scope_bots TEXT NOT NULL,
    scope_domains TEXT NOT NULL,
    modality TEXT NOT NULL CHECK (modality IN ('MUST', 'MUST_NOT', 'MAY', 'REQUIRES_APPROVAL')),
    action_patterns TEXT NOT NULL,
    supersedes TEXT NOT NULL,
    expires_at TEXT,
    text_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rule_index (
    rule_id TEXT NOT NULL,
    bot TEXT NOT NULL,
    domain TEXT NOT NULL,
    PRIMARY KEY (rule_id, bot, domain)
);

CREATE INDEX IF NOT EXISTS idx_rule_index_bot_domain ON rule_index (bot, domain);
CREATE INDEX IF NOT EXISTS idx_rules_given_at ON rules (given_at);
CREATE INDEX IF NOT EXISTS idx_rules_expires_at ON rules (expires_at);

CREATE TABLE IF NOT EXISTS rule_supersedes (
    rule_id TEXT NOT NULL,
    superseded_id TEXT NOT NULL,
    PRIMARY KEY (rule_id, superseded_id)
);

CREATE INDEX IF NOT EXISTS idx_rule_supersedes_target ON rule_supersedes (superseded_id);

CREATE TABLE IF NOT EXISTS receipts (
    seq INTEGER PRIMARY KEY,
    receipt_id TEXT UNIQUE NOT NULL,
    timestamp TEXT NOT NULL,
    bot TEXT NOT NULL,
    action TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('ALLOW', 'DENY', 'NEEDS_APPROVAL')),
    reason TEXT NOT NULL,
    rule_ids TEXT NOT NULL,
    rule_hashes TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    receipt_hash TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_receipts_bot ON receipts (bot);
CREATE INDEX IF NOT EXISTS idx_receipts_timestamp ON receipts (timestamp);

CREATE TRIGGER IF NOT EXISTS trg_rules_no_update
BEFORE UPDATE ON rules
BEGIN
    SELECT RAISE(ABORT, 'rules table is append-only; supersede instead of updating');
END;

CREATE TRIGGER IF NOT EXISTS trg_rules_no_delete
BEFORE DELETE ON rules
BEGIN
    SELECT RAISE(ABORT, 'rules table is append-only; supersede instead of deleting');
END;
"""


def _row_to_rule(row: sqlite3.Row) -> Rule:
    return Rule(
        id=row["id"],
        quote=row["quote"],
        given_at=row["given_at"],
        created_at=row["created_at"],
        source=RuleSource(row["source"]),
        relayed_by=row["relayed_by"],
        scope_bots=tuple(json.loads(row["scope_bots"])),
        scope_domains=tuple(json.loads(row["scope_domains"])),
        modality=Modality(row["modality"]),
        action_patterns=tuple(json.loads(row["action_patterns"])),
        supersedes=tuple(json.loads(row["supersedes"])),
        expires_at=row["expires_at"],
        text_hash=row["text_hash"],
    )


def _row_to_receipt(row: sqlite3.Row) -> Receipt:
    return Receipt(
        seq=row["seq"],
        receipt_id=row["receipt_id"],
        timestamp=row["timestamp"],
        bot=row["bot"],
        action=row["action"],
        decision=Decision(row["decision"]),
        reason=row["reason"],
        rule_ids=tuple(json.loads(row["rule_ids"])),
        rule_hashes=json.loads(row["rule_hashes"]),
        prev_hash=row["prev_hash"],
        receipt_hash=row["receipt_hash"],
    )


def _rule_summary(rule: Rule) -> Dict[str, Any]:
    return {
        "id": rule.id,
        "quote": rule.quote,
        "given_at": rule.given_at,
        "source": rule.source.value,
        "relayed_by": rule.relayed_by,
        "scope_bots": list(rule.scope_bots),
        "scope_domains": list(rule.scope_domains),
        "modality": rule.modality.value,
        "action_patterns": list(rule.action_patterns),
    }


def _opposing_modalities(m1: Modality, m2: Modality) -> Optional[str]:
    """Return 'hard' if MUST_NOT opposes another modality, 'soft' if REQUIRES_APPROVAL opposes ALLOW, else None."""
    if m1 == m2:
        return None
    pair = {m1, m2}
    if Modality.MUST_NOT in pair:
        return "hard"
    if Modality.REQUIRES_APPROVAL in pair and (Modality.MUST in pair or Modality.MAY in pair):
        return "soft"
    return None


def _rule_strictly_narrows(narrow: Rule, broad: Rule, p_narrow: ParsedPattern, p_broad: ParsedPattern) -> bool:
    """Return True if narrow rule is strictly more specific than broad rule on overlapping pair."""
    if not scope_subset(narrow.scope_bots, broad.scope_bots):
        return False
    if not scope_subset(narrow.scope_domains, broad.scope_domains):
        return False
    if not pattern_narrows(p_narrow, p_broad):
        return False
    same_bots = set(narrow.scope_bots) == set(broad.scope_bots)
    same_domains = set(narrow.scope_domains) == set(broad.scope_domains)
    same_pat = pattern_narrows(p_broad, p_narrow)
    return not (same_bots and same_domains and same_pat)


class LatticeStore:
    """Concurrent-safe SQLite WAL store for a multi-agent rule lattice."""

    def __init__(self, db_path: str | Path, risky_domains: Iterable[str] = RISKY_DOMAINS):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.risky_domains = frozenset(risky_domains)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=30.0,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=30000;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(SCHEMA_SQL)
        finally:
            conn.close()

    def _find_cycle(self, conn: sqlite3.Connection, new_id: str, new_supersedes: Sequence[str]) -> Optional[List[str]]:
        if not new_supersedes:
            return None
        for target in new_supersedes:
            if target == new_id:
                return [new_id, new_id]

        edges: Dict[str, List[str]] = {}
        rows = conn.execute("SELECT rule_id, superseded_id FROM rule_supersedes").fetchall()
        for r in rows:
            edges.setdefault(r["rule_id"], []).append(r["superseded_id"])
        edges[new_id] = list(new_supersedes)

        visited: Set[str] = set()
        stack: List[Tuple[str, List[str]]] = [(t, [new_id, t]) for t in new_supersedes]
        while stack:
            node, path = stack.pop()
            if node == new_id:
                return path
            if node in visited:
                continue
            visited.add(node)
            for nxt in edges.get(node, ()):
                if nxt == new_id:
                    return path + [new_id]
                if nxt not in visited:
                    stack.append((nxt, path + [nxt]))
        return None

    def _transitive_supersedes(self, conn: sqlite3.Connection, start_ids: Sequence[str]) -> Set[str]:
        if not start_ids:
            return set()
        rows = conn.execute("SELECT rule_id, superseded_id FROM rule_supersedes").fetchall()
        edges: Dict[str, List[str]] = {}
        for r in rows:
            edges.setdefault(r["rule_id"], []).append(r["superseded_id"])
        seen: Set[str] = set()
        stack = list(start_ids)
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            for nxt in edges.get(cur, ()):
                if nxt not in seen:
                    stack.append(nxt)
        return seen

    def _superseded_ids_as_of(self, conn: sqlite3.Connection, at_iso: str) -> Set[str]:
        rows = conn.execute(
            """
            SELECT rs.superseded_id
            FROM rule_supersedes rs
            JOIN rules r ON r.id = rs.rule_id
            WHERE r.given_at <= ?
            """,
            (at_iso,),
        ).fetchall()
        return {r["superseded_id"] for r in rows}

    def _candidate_overlapping_rules(
        self,
        conn: sqlite3.Connection,
        scope_bots: Sequence[str],
        scope_domains: Sequence[str],
        at_iso: str,
    ) -> List[Rule]:
        if "*" in scope_bots:
            bot_clause = "1=1"
            bot_params: List[str] = []
        else:
            targets = list(set(scope_bots) | {"*"})
            bot_clause = f"ri.bot IN ({','.join('?' for _ in targets)})"
            bot_params = targets

        if "*" in scope_domains:
            dom_clause = "1=1"
            dom_params: List[str] = []
        else:
            targets = list(set(scope_domains) | {"*"})
            dom_clause = f"ri.domain IN ({','.join('?' for _ in targets)})"
            dom_params = targets

        sql = f"""
            SELECT DISTINCT r.*
            FROM rules r
            JOIN rule_index ri ON ri.rule_id = r.id
            WHERE {bot_clause}
              AND {dom_clause}
              AND (r.expires_at IS NULL OR r.expires_at > ?)
              AND r.id NOT IN (SELECT superseded_id FROM rule_supersedes)
        """
        rows = conn.execute(sql, bot_params + dom_params + [at_iso]).fetchall()
        return [_row_to_rule(row) for row in rows]

    def _compare_pair_for_conflict(self, cand: Rule, existing: Rule) -> Optional[Conflict]:
        opp = _opposing_modalities(cand.modality, existing.modality)
        if opp is None:
            return None

        b_ov = scope_overlap(cand.scope_bots, existing.scope_bots)
        if not b_ov:
            return None
        d_ov = scope_overlap(cand.scope_domains, existing.scope_domains)
        if not d_ov:
            return None

        cand_pats = [parse_pattern(p) for p in cand.action_patterns]
        ex_pats = [parse_pattern(p) for p in existing.action_patterns]

        overlapping_pairs: List[Tuple[ParsedPattern, ParsedPattern]] = []
        for cp in cand_pats:
            for ep in ex_pats:
                if patterns_overlap(cp, ep):
                    overlapping_pairs.append((cp, ep))

        if not overlapping_pairs:
            return None

        overlap_info = {
            "bots": b_ov,
            "domains": d_ov,
            "patterns": [f"{cp.raw} <-> {ep.raw}" for cp, ep in overlapping_pairs],
        }

        if cand.source == RuleSource.RELAYED and existing.source == RuleSource.OWNER:
            return Conflict(
                conflict_type="RELAYED_VS_DIRECT",
                severity="hard",
                rule_a=_rule_summary(cand),
                rule_b=_rule_summary(existing),
                overlap=overlap_info,
                resolution_hint=(
                    f"Direct owner rule {existing.id} outranks relayed rule {cand.id}. "
                    f"Have the owner confirm directly with: lattice add --source owner --supersedes {existing.id} ..."
                ),
            )
        if cand.source == RuleSource.OWNER and existing.source == RuleSource.RELAYED:
            return Conflict(
                conflict_type="RELAYED_VS_DIRECT",
                severity="soft",
                rule_a=_rule_summary(cand),
                rule_b=_rule_summary(existing),
                overlap=overlap_info,
                resolution_hint=(
                    f"Direct owner rule {cand.id} outranks relayed rule {existing.id}; "
                    f"pass --supersedes {existing.id} to retire the relayed rule explicitly."
                ),
            )

        unresolved_pairs: List[Tuple[ParsedPattern, ParsedPattern]] = []
        for cp, ep in overlapping_pairs:
            if _rule_strictly_narrows(cand, existing, cp, ep) or _rule_strictly_narrows(existing, cand, ep, cp):
                continue
            unresolved_pairs.append((cp, ep))

        if not unresolved_pairs:
            return None

        overlap_info["patterns"] = [f"{cp.raw} <-> {ep.raw}" for cp, ep in unresolved_pairs]
        ctype = "HARD_CONTRADICTION" if opp == "hard" else "APPROVAL_CONFLICT"
        return Conflict(
            conflict_type=ctype,
            severity=opp,
            rule_a=_rule_summary(cand),
            rule_b=_rule_summary(existing),
            overlap=overlap_info,
            resolution_hint=(
                f"Resolve by superseding {existing.id}: "
                f"lattice add --supersedes {existing.id} --modality {cand.modality.value} ..."
            ),
        )

    def add_rule(
        self,
        *,
        quote: str,
        modality: str | Modality,
        action_patterns: Sequence[str],
        scope_bots: Sequence[str] = ("*",),
        scope_domains: Sequence[str] = ("*",),
        source: str | RuleSource = RuleSource.OWNER,
        relayed_by: Optional[str] = None,
        given_at: Optional[str] = None,
        supersedes: Sequence[str] = (),
        expires_at: Optional[str] = None,
        rule_id: Optional[str] = None,
        force: bool = False,
    ) -> Tuple[Rule, List[Conflict]]:
        mod = Modality(modality) if not isinstance(modality, Modality) else modality
        src = RuleSource(source) if not isinstance(source, RuleSource) else source
        if src == RuleSource.RELAYED and not relayed_by:
            raise ValueError("relayed_by is required when source is 'relayed'")
        if src == RuleSource.OWNER:
            relayed_by = None

        bots = sorted(set(b.strip() for b in scope_bots if b.strip())) or ["*"]
        domains = sorted(set(d.strip() for d in scope_domains if d.strip())) or ["*"]
        pats = [p.strip() for p in action_patterns if p.strip()]
        if not pats:
            raise ValueError("At least one action pattern is required")
        for p in pats:
            parse_pattern(p)

        sup_list = sorted(set(s.strip() for s in supersedes if s.strip()))
        now_iso = utc_now_iso()
        given_iso = normalize_iso(given_at) or now_iso
        exp_iso = normalize_iso(expires_at)
        rid = rule_id or f"R-{uuid.uuid4().hex[:12]}"

        text_hash = compute_rule_hash(
            rule_id=rid,
            quote=quote,
            given_at=given_iso,
            source=src.value,
            relayed_by=relayed_by,
            scope_bots=bots,
            scope_domains=domains,
            modality=mod.value,
            action_patterns=pats,
            supersedes=sup_list,
            expires_at=exp_iso,
        )

        candidate = Rule(
            id=rid,
            quote=quote,
            given_at=given_iso,
            created_at=now_iso,
            source=src,
            relayed_by=relayed_by,
            scope_bots=tuple(bots),
            scope_domains=tuple(domains),
            modality=mod,
            action_patterns=tuple(pats),
            supersedes=tuple(sup_list),
            expires_at=exp_iso,
            text_hash=text_hash,
        )

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            exists = conn.execute("SELECT 1 FROM rules WHERE id = ?", (rid,)).fetchone()
            if exists:
                conn.execute("ROLLBACK")
                raise ValueError(f"Rule id already exists: {rid}")

            cycle = self._find_cycle(conn, rid, sup_list)
            if cycle:
                conn.execute("ROLLBACK")
                raise CycleError(f"Supersession cycle detected: {' -> '.join(cycle)}", cycle)

            trans_sup = self._transitive_supersedes(conn, sup_list)
            conflicts: List[Conflict] = []
            if exp_iso is None or exp_iso > now_iso:
                candidates = self._candidate_overlapping_rules(conn, bots, domains, now_iso)
                for ex in candidates:
                    if ex.id in trans_sup:
                        continue
                    c = self._compare_pair_for_conflict(candidate, ex)
                    if c is not None:
                        conflicts.append(c)

            hard_conflicts = [c for c in conflicts if c.severity == "hard"]
            if hard_conflicts and not force:
                conn.execute("ROLLBACK")
                raise ConflictError(
                    f"Refused rule {rid}: {len(hard_conflicts)} unresolved hard conflict(s). Pass --force to override.",
                    conflicts,
                )

            conn.execute(
                """
                INSERT INTO rules (
                    id, quote, given_at, created_at, source, relayed_by,
                    scope_bots, scope_domains, modality, action_patterns,
                    supersedes, expires_at, text_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    candidate.id,
                    candidate.quote,
                    candidate.given_at,
                    candidate.created_at,
                    candidate.source.value,
                    candidate.relayed_by,
                    json.dumps(list(candidate.scope_bots), ensure_ascii=False),
                    json.dumps(list(candidate.scope_domains), ensure_ascii=False),
                    candidate.modality.value,
                    json.dumps(list(candidate.action_patterns), ensure_ascii=False),
                    json.dumps(list(candidate.supersedes), ensure_ascii=False),
                    candidate.expires_at,
                    candidate.text_hash,
                ),
            )

            idx_rows = [(candidate.id, b, d) for b in bots for d in domains]
            conn.executemany(
                "INSERT INTO rule_index (rule_id, bot, domain) VALUES (?, ?, ?)",
                idx_rows,
            )
            if sup_list:
                conn.executemany(
                    "INSERT INTO rule_supersedes (rule_id, superseded_id) VALUES (?, ?)",
                    [(candidate.id, s) for s in sup_list],
                )
            conn.execute("COMMIT")
            return candidate, conflicts
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def list_rules(self, *, active_only: bool = False, at: Optional[str] = None) -> List[Rule]:
        at_iso = normalize_iso(at) or utc_now_iso()
        conn = self._connect()
        try:
            if not active_only:
                rows = conn.execute("SELECT * FROM rules ORDER BY given_at ASC, created_at ASC, id ASC").fetchall()
                return [_row_to_rule(r) for r in rows]
            sup = self._superseded_ids_as_of(conn, at_iso)
            rows = conn.execute(
                """
                SELECT * FROM rules
                WHERE given_at <= ?
                  AND (expires_at IS NULL OR expires_at > ?)
                ORDER BY given_at ASC, created_at ASC, id ASC
                """,
                (at_iso, at_iso),
            ).fetchall()
            return [_row_to_rule(r) for r in rows if r["id"] not in sup]
        finally:
            conn.close()

    def detect_all_conflicts(self, *, at: Optional[str] = None) -> List[Conflict]:
        active = self.list_rules(active_only=True, at=at)
        conflicts: List[Conflict] = []
        n = len(active)
        for i in range(n):
            for j in range(i + 1, n):
                c = self._compare_pair_for_conflict(active[i], active[j])
                if c is not None:
                    conflicts.append(c)
        return conflicts

    def _evaluate_in_conn(
        self,
        conn: sqlite3.Connection,
        bot: str,
        action: str,
        at_iso: str,
    ) -> DecisionResult:
        act = parse_action(action)
        rows = conn.execute(
            """
            SELECT DISTINCT r.*
            FROM rules r
            JOIN rule_index ri ON ri.rule_id = r.id
            WHERE ri.bot IN (?, '*')
              AND ri.domain IN (?, '*')
              AND r.given_at <= ?
              AND (r.expires_at IS NULL OR r.expires_at > ?)
              AND r.id NOT IN (
                  SELECT rs.superseded_id
                  FROM rule_supersedes rs
                  JOIN rules r2 ON r2.id = rs.rule_id
                  WHERE r2.given_at <= ?
              )
            """,
            (bot, act.domain, at_iso, at_iso, at_iso),
        ).fetchall()

        matched: List[Tuple[Rule, Tuple[int, int, int]]] = []
        for row in rows:
            rule = _row_to_rule(row)
            pat_spec = best_matching_pattern_spec(rule.action_patterns, act)
            if pat_spec is None:
                continue
            spec = (
                scope_specificity(rule.scope_bots),
                scope_specificity(rule.scope_domains),
                pat_spec,
            )
            matched.append((rule, spec))

        if not matched:
            if act.domain in self.risky_domains:
                return DecisionResult(
                    bot=bot,
                    action=action,
                    domain=act.domain,
                    decision=Decision.DENY,
                    reason=f"No matching active rule; risky domain '{act.domain}' defaults to DENY.",
                    deciding_rules=(),
                    all_matching_rule_ids=(),
                )
            return DecisionResult(
                bot=bot,
                action=action,
                domain=act.domain,
                decision=Decision.ALLOW,
                reason=f"No matching active rule; non-risky domain '{act.domain}' defaults to ALLOW.",
                deciding_rules=(),
                all_matching_rule_ids=(),
            )

        all_ids = tuple(r.id for r, _ in matched)

        owner_matched = [pair for pair in matched if pair[0].source == RuleSource.OWNER]
        pool = owner_matched if owner_matched else matched

        maximal: List[Tuple[Rule, Tuple[int, int, int]]] = []
        for r_i, s_i in pool:
            dominated = any(tuple_dominates(s_j, s_i) for r_j, s_j in pool if r_j.id != r_i.id)
            if not dominated:
                maximal.append((r_i, s_i))

        decisions = {MODALITY_TO_DECISION[r.modality] for r, _ in maximal}
        if len(decisions) == 1:
            dec = next(iter(decisions))
            winners = tuple(sorted((r for r, _ in maximal), key=lambda x: x.id))
            return DecisionResult(
                bot=bot,
                action=action,
                domain=act.domain,
                decision=dec,
                reason=f"Decided by lattice maximal rule(s): {', '.join(r.id for r in winners)}.",
                deciding_rules=winners,
                all_matching_rule_ids=all_ids,
            )

        max_given = max(r.given_at for r, _ in maximal)
        newest = [r for r, _ in maximal if r.given_at == max_given]
        newest_decisions = {MODALITY_TO_DECISION[r.modality] for r in newest}
        if len(newest_decisions) == 1:
            dec = next(iter(newest_decisions))
            winners = tuple(sorted(newest, key=lambda x: x.id))
            return DecisionResult(
                bot=bot,
                action=action,
                domain=act.domain,
                decision=dec,
                reason=f"Equal/incomparable specificity resolved by recency ({max_given}): {', '.join(r.id for r in winners)}.",
                deciding_rules=winners,
                all_matching_rule_ids=all_ids,
                tie_broken_by="recency",
            )

        top_rank = max(MODALITY_FAIL_CLOSED_RANK[r.modality] for r in newest)
        winners = tuple(sorted((r for r in newest if MODALITY_FAIL_CLOSED_RANK[r.modality] == top_rank), key=lambda x: x.id))
        dec = MODALITY_TO_DECISION[winners[0].modality]
        return DecisionResult(
            bot=bot,
            action=action,
            domain=act.domain,
            decision=dec,
            reason=f"Unresolved equal-specificity tie at {max_given}; fail-closed selected {dec.value} via {', '.join(r.id for r in winners)}.",
            deciding_rules=winners,
            all_matching_rule_ids=all_ids,
            tie_broken_by="fail_closed",
        )

    def check(
        self,
        *,
        bot: str,
        action: str,
        at: Optional[str] = None,
        write_receipt: bool = True,
    ) -> DecisionResult:
        at_iso = normalize_iso(at) or utc_now_iso()
        conn = self._connect()
        try:
            if not write_receipt:
                return self._evaluate_in_conn(conn, bot, action, at_iso)

            conn.execute("BEGIN IMMEDIATE")
            res = self._evaluate_in_conn(conn, bot, action, at_iso)
            last = conn.execute(
                "SELECT seq, receipt_hash FROM receipts ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            seq = (last["seq"] + 1) if last else 1
            prev_hash = last["receipt_hash"] if last else "GENESIS"
            receipt_id = f"rcpt-{uuid.uuid4().hex[:12]}"
            ts = at_iso
            rule_ids = [r.id for r in res.deciding_rules]
            rule_hashes = {r.id: r.text_hash for r in res.deciding_rules}
            rhash = compute_receipt_hash(
                seq=seq,
                receipt_id=receipt_id,
                timestamp=ts,
                bot=bot,
                action=action,
                decision=res.decision.value,
                reason=res.reason,
                rule_ids=rule_ids,
                rule_hashes=rule_hashes,
                prev_hash=prev_hash,
            )
            conn.execute(
                """
                INSERT INTO receipts (
                    seq, receipt_id, timestamp, bot, action, decision,
                    reason, rule_ids, rule_hashes, prev_hash, receipt_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    seq,
                    receipt_id,
                    ts,
                    bot,
                    action,
                    res.decision.value,
                    res.reason,
                    json.dumps(rule_ids, ensure_ascii=False),
                    json.dumps(rule_hashes, sort_keys=True, ensure_ascii=False),
                    prev_hash,
                    rhash,
                ),
            )
            conn.execute("COMMIT")
            return DecisionResult(
                bot=res.bot,
                action=res.action,
                domain=res.domain,
                decision=res.decision,
                reason=res.reason,
                deciding_rules=res.deciding_rules,
                all_matching_rule_ids=res.all_matching_rule_ids,
                tie_broken_by=res.tie_broken_by,
                receipt_id=receipt_id,
                receipt_hash=rhash,
            )
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def verify_audit_chain(self) -> Dict[str, Any]:
        conn = self._connect()
        try:
            errors: List[str] = []
            rule_hashes: Dict[str, str] = {}
            for row in conn.execute("SELECT * FROM rules"):
                rule = _row_to_rule(row)
                recomputed = compute_rule_hash(
                    rule_id=rule.id,
                    quote=rule.quote,
                    given_at=rule.given_at,
                    source=rule.source.value,
                    relayed_by=rule.relayed_by,
                    scope_bots=list(rule.scope_bots),
                    scope_domains=list(rule.scope_domains),
                    modality=rule.modality.value,
                    action_patterns=list(rule.action_patterns),
                    supersedes=list(rule.supersedes),
                    expires_at=rule.expires_at,
                )
                if recomputed != rule.text_hash:
                    errors.append(f"Rule {rule.id} text_hash mismatch (possible tampering)")
                rule_hashes[rule.id] = rule.text_hash

            expected_prev = "GENESIS"
            expected_seq = 1
            count = 0
            for row in conn.execute("SELECT * FROM receipts ORDER BY seq ASC"):
                count += 1
                rcpt = _row_to_receipt(row)
                if rcpt.seq != expected_seq:
                    errors.append(f"Receipt sequence gap at seq={rcpt.seq} (expected {expected_seq})")
                if rcpt.prev_hash != expected_prev:
                    errors.append(
                        f"Receipt {rcpt.receipt_id} (seq={rcpt.seq}) prev_hash broken: "
                        f"expected {expected_prev[:12]}..., got {rcpt.prev_hash[:12]}..."
                    )
                recomputed = compute_receipt_hash(
                    seq=rcpt.seq,
                    receipt_id=rcpt.receipt_id,
                    timestamp=rcpt.timestamp,
                    bot=rcpt.bot,
                    action=rcpt.action,
                    decision=rcpt.decision.value,
                    reason=rcpt.reason,
                    rule_ids=list(rcpt.rule_ids),
                    rule_hashes=rcpt.rule_hashes,
                    prev_hash=rcpt.prev_hash,
                )
                if recomputed != rcpt.receipt_hash:
                    errors.append(f"Receipt {rcpt.receipt_id} (seq={rcpt.seq}) receipt_hash mismatch (tampered)")
                for rid, rhash in rcpt.rule_hashes.items():
                    if rid not in rule_hashes:
                        errors.append(f"Receipt {rcpt.receipt_id} references missing rule {rid}")
                    elif rule_hashes[rid] != rhash:
                        errors.append(f"Receipt {rcpt.receipt_id} rule_hash for {rid} does not match rules table")
                expected_prev = rcpt.receipt_hash
                expected_seq = rcpt.seq + 1

            return {
                "valid": len(errors) == 0,
                "rules_checked": len(rule_hashes),
                "receipts_checked": count,
                "errors": errors,
            }
        finally:
            conn.close()

    def audit_by_action(self, action_query: str) -> List[Receipt]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM receipts WHERE action LIKE ? ORDER BY seq ASC",
                (f"%{action_query}%",),
            ).fetchall()
            return [_row_to_receipt(r) for r in rows]
        finally:
            conn.close()

    def audit_by_rule(self, rule_id: str) -> List[Receipt]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM receipts WHERE rule_ids LIKE ? ORDER BY seq ASC",
                (f'%"{rule_id}"%',),
            ).fetchall()
            out: List[Receipt] = []
            for r in rows:
                rcpt = _row_to_receipt(r)
                if rule_id in rcpt.rule_ids:
                    out.append(rcpt)
            return out
        finally:
            conn.close()

    def diff(self, *, since: str, at: Optional[str] = None) -> DiffReport:
        since_iso = normalize_iso(since)
        assert since_iso is not None
        at_iso = normalize_iso(at) or utc_now_iso()
        report = DiffReport(since=since_iso, evaluated_at=at_iso)

        conn = self._connect()
        try:
            added_rows = conn.execute(
                "SELECT * FROM rules WHERE created_at >= ? OR given_at >= ? ORDER BY given_at ASC",
                (since_iso, since_iso),
            ).fetchall()
            report.rules_added = [_rule_summary(_row_to_rule(r)) for r in added_rows]

            exp_rows = conn.execute(
                "SELECT * FROM rules WHERE expires_at IS NOT NULL AND expires_at >= ? AND expires_at <= ? ORDER BY expires_at ASC",
                (since_iso, at_iso),
            ).fetchall()
            report.rules_expired = [_rule_summary(_row_to_rule(r)) for r in exp_rows]

            sup_rows = conn.execute(
                """
                SELECT DISTINCT old_r.*
                FROM rules old_r
                JOIN rule_supersedes rs ON rs.superseded_id = old_r.id
                JOIN rules new_r ON new_r.id = rs.rule_id
                WHERE new_r.created_at >= ? OR new_r.given_at >= ?
                """,
                (since_iso, since_iso),
            ).fetchall()
            report.rules_superseded = [_rule_summary(_row_to_rule(r)) for r in sup_rows]

            receipt_rows = conn.execute("SELECT * FROM receipts ORDER BY seq ASC").fetchall()
            report.total_receipts_checked = len(receipt_rows)
            for row in receipt_rows:
                rcpt = _row_to_receipt(row)
                new_res = self._evaluate_in_conn(conn, rcpt.bot, rcpt.action, at_iso)
                if new_res.decision != rcpt.decision:
                    report.flipped_receipts.append({
                        "receipt_id": rcpt.receipt_id,
                        "seq": rcpt.seq,
                        "timestamp": rcpt.timestamp,
                        "bot": rcpt.bot,
                        "action": rcpt.action,
                        "old_decision": rcpt.decision.value,
                        "old_rule_ids": list(rcpt.rule_ids),
                        "new_decision": new_res.decision.value,
                        "new_rule_ids": [r.id for r in new_res.deciding_rules],
                        "new_reason": new_res.reason,
                    })
            return report
        finally:
            conn.close()

    def export_brief(self, *, bot: str, at: Optional[str] = None) -> str:
        at_iso = normalize_iso(at) or utc_now_iso()
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT DISTINCT r.*
                FROM rules r
                JOIN rule_index ri ON ri.rule_id = r.id
                WHERE ri.bot IN (?, '*')
                  AND r.given_at <= ?
                  AND (r.expires_at IS NULL OR r.expires_at > ?)
                  AND r.id NOT IN (
                      SELECT rs.superseded_id
                      FROM rule_supersedes rs
                      JOIN rules r2 ON r2.id = rs.rule_id
                      WHERE r2.given_at <= ?
                  )
                ORDER BY r.given_at DESC, r.id ASC
                """,
                (bot, at_iso, at_iso, at_iso),
            ).fetchall()
            rules = [_row_to_rule(r) for r in rows]
        finally:
            conn.close()

        bt = chr(96)
        lines: List[str] = [
            f"# Active Rule Brief for {bt}{bot}{bt}",
            "",
            f"- Effective as of: {bt}{at_iso}{bt}",
            f"- Active rules: {bt}{len(rules)}{bt}",
            f"- Default on empty/unmatched risky domains ({', '.join(sorted(self.risky_domains))}): {bt}DENY{bt}",
            "",
        ]
        if not rules:
            lines.append("_No active rules currently apply to this bot._")
            lines.append("")
            return "\n".join(lines)

        order = [Modality.MUST_NOT, Modality.REQUIRES_APPROVAL, Modality.MUST, Modality.MAY]
        for mod in order:
            group = [r for r in rules if r.modality == mod]
            if not group:
                continue
            lines.append(f"## {mod.value} ({len(group)})")
            lines.append("")
            for r in group:
                prov = "owner (direct)" if r.source == RuleSource.OWNER else f"relayed by {r.relayed_by}"
                exp = f" | expires {bt}{r.expires_at}{bt}" if r.expires_at else ""
                doms = ", ".join(r.scope_domains)
                pats = ", ".join(r.action_patterns)
                lines.append(f"- **{r.id}** [{bt}{doms}{bt}] patterns: {bt}{pats}{bt} ({prov}, {r.given_at[:10]}{exp})")
                lines.append(f'  > "{r.quote}"')
            lines.append("")
        return "\n".join(lines)
