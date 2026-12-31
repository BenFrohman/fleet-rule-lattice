"""fleet-rule-lattice: Typed, checkable rule constitution for multi-agent fleets."""

from .models import (
    Conflict,
    Decision,
    DecisionResult,
    DiffReport,
    Modality,
    Receipt,
    Rule,
    RuleSource,
    RISKY_DOMAINS,
)
from .store import ConflictError, CycleError, LatticeStore

__all__ = [
    "Conflict",
    "ConflictError",
    "CycleError",
    "Decision",
    "DecisionResult",
    "DiffReport",
    "LatticeStore",
    "Modality",
    "Receipt",
    "Rule",
    "RuleSource",
    "RISKY_DOMAINS",
]
__version__ = "0.1.0"
