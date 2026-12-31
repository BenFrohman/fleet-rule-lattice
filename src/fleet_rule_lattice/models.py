"""Data models and canonical hashing for fleet-rule-lattice."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import hashlib
import json
from typing import Any, Dict, List, Optional, Tuple


RISKY_DOMAINS = frozenset({
    "git",
    "posting",
    "money",
    "publishing",
    "deletion",
    "email",
    "shell",
    "secrets",
})


class Modality(str, Enum):
    MUST = "MUST"
    MUST_NOT = "MUST_NOT"
    MAY = "MAY"
    REQUIRES_APPROVAL = "REQUIRES_APPROVAL"


class RuleSource(str, Enum):
    OWNER = "owner"
    RELAYED = "relayed"


class Decision(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    NEEDS_APPROVAL = "NEEDS_APPROVAL"


MODALITY_TO_DECISION: Dict[Modality, Decision] = {
    Modality.MUST: Decision.ALLOW,
    Modality.MAY: Decision.ALLOW,
    Modality.REQUIRES_APPROVAL: Decision.NEEDS_APPROVAL,
    Modality.MUST_NOT: Decision.DENY,
}

# Fail-closed priority for unbreakable ties: DENY > NEEDS_APPROVAL > ALLOW
MODALITY_FAIL_CLOSED_RANK: Dict[Modality, int] = {
    Modality.MUST_NOT: 4,
    Modality.REQUIRES_APPROVAL: 3,
    Modality.MUST: 2,
    Modality.MAY: 1,
}

DECISION_EXIT_CODE: Dict[Decision, int] = {
    Decision.ALLOW: 0,
    Decision.NEEDS_APPROVAL: 2,
    Decision.DENY: 3,
}


def canonical_json(obj: Any) -> str:
    """Return deterministic UTF-8 JSON for hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_canonical(obj: Any) -> str:
    """Compute hex SHA-256 over canonical JSON."""
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def compute_rule_hash(
    rule_id: str,
    quote: str,
    given_at: str,
    source: str,
    relayed_by: Optional[str],
    scope_bots: List[str],
    scope_domains: List[str],
    modality: str,
    action_patterns: List[str],
    supersedes: List[str],
    expires_at: Optional[str],
) -> str:
    payload = {
        "id": rule_id,
        "quote": quote,
        "given_at": given_at,
        "source": source,
        "relayed_by": relayed_by,
        "scope_bots": sorted(scope_bots),
        "scope_domains": sorted(scope_domains),
        "modality": modality,
        "action_patterns": sorted(action_patterns),
        "supersedes": sorted(supersedes),
        "expires_at": expires_at,
    }
    return sha256_canonical(payload)


def compute_receipt_hash(
    seq: int,
    receipt_id: str,
    timestamp: str,
    bot: str,
    action: str,
    decision: str,
    reason: str,
    rule_ids: List[str],
    rule_hashes: Dict[str, str],
    prev_hash: str,
) -> str:
    payload = {
        "seq": seq,
        "receipt_id": receipt_id,
        "timestamp": timestamp,
        "bot": bot,
        "action": action,
        "decision": decision,
        "reason": reason,
        "rule_ids": rule_ids,
        "rule_hashes": rule_hashes,
        "prev_hash": prev_hash,
    }
    return sha256_canonical(payload)


@dataclass(frozen=True)
class Rule:
    id: str
    quote: str
    given_at: str
    created_at: str
    source: RuleSource
    relayed_by: Optional[str]
    scope_bots: Tuple[str, ...]
    scope_domains: Tuple[str, ...]
    modality: Modality
    action_patterns: Tuple[str, ...]
    supersedes: Tuple[str, ...]
    expires_at: Optional[str]
    text_hash: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "quote": self.quote,
            "given_at": self.given_at,
            "created_at": self.created_at,
            "source": self.source.value,
            "relayed_by": self.relayed_by,
            "scope_bots": list(self.scope_bots),
            "scope_domains": list(self.scope_domains),
            "modality": self.modality.value,
            "action_patterns": list(self.action_patterns),
            "supersedes": list(self.supersedes),
            "expires_at": self.expires_at,
            "text_hash": self.text_hash,
        }


@dataclass(frozen=True)
class Conflict:
    conflict_type: str  # HARD_CONTRADICTION | RELAYED_VS_DIRECT | SUPERSESSION_CYCLE | APPROVAL_CONFLICT
    severity: str       # hard | soft
    rule_a: Dict[str, Any]
    rule_b: Dict[str, Any]
    overlap: Dict[str, Any]
    resolution_hint: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "conflict_type": self.conflict_type,
            "severity": self.severity,
            "rule_a": self.rule_a,
            "rule_b": self.rule_b,
            "overlap": self.overlap,
            "resolution_hint": self.resolution_hint,
        }


@dataclass(frozen=True)
class DecisionResult:
    bot: str
    action: str
    domain: str
    decision: Decision
    reason: str
    deciding_rules: Tuple[Rule, ...]
    all_matching_rule_ids: Tuple[str, ...]
    tie_broken_by: Optional[str] = None
    receipt_id: Optional[str] = None
    receipt_hash: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "bot": self.bot,
            "action": self.action,
            "domain": self.domain,
            "decision": self.decision.value,
            "exit_code": DECISION_EXIT_CODE[self.decision],
            "reason": self.reason,
            "tie_broken_by": self.tie_broken_by,
            "deciding_rules": [
                {
                    "id": r.id,
                    "modality": r.modality.value,
                    "source": r.source.value,
                    "relayed_by": r.relayed_by,
                    "given_at": r.given_at,
                    "quote": r.quote,
                    "text_hash": r.text_hash,
                }
                for r in self.deciding_rules
            ],
            "all_matching_rule_ids": list(self.all_matching_rule_ids),
            "receipt_id": self.receipt_id,
            "receipt_hash": self.receipt_hash,
        }


@dataclass(frozen=True)
class Receipt:
    seq: int
    receipt_id: str
    timestamp: str
    bot: str
    action: str
    decision: Decision
    reason: str
    rule_ids: Tuple[str, ...]
    rule_hashes: Dict[str, str]
    prev_hash: str
    receipt_hash: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "seq": self.seq,
            "receipt_id": self.receipt_id,
            "timestamp": self.timestamp,
            "bot": self.bot,
            "action": self.action,
            "decision": self.decision.value,
            "reason": self.reason,
            "rule_ids": list(self.rule_ids),
            "rule_hashes": dict(self.rule_hashes),
            "prev_hash": self.prev_hash,
            "receipt_hash": self.receipt_hash,
        }


@dataclass
class DiffReport:
    since: str
    evaluated_at: str
    rules_added: List[Dict[str, Any]] = field(default_factory=list)
    rules_expired: List[Dict[str, Any]] = field(default_factory=list)
    rules_superseded: List[Dict[str, Any]] = field(default_factory=list)
    flipped_receipts: List[Dict[str, Any]] = field(default_factory=list)
    total_receipts_checked: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "since": self.since,
            "evaluated_at": self.evaluated_at,
            "rules_added": self.rules_added,
            "rules_expired": self.rules_expired,
            "rules_superseded": self.rules_superseded,
            "flipped_receipts": self.flipped_receipts,
            "total_receipts_checked": self.total_receipts_checked,
        }
