"""Action parsing, pattern matching, overlap detection, and lattice specificity."""

from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase
import shlex
from typing import Dict, Iterable, List, Optional, Sequence, Tuple


@dataclass(frozen=True)
class ParsedAction:
    raw: str
    name: str
    domain: str
    args: Dict[str, str]


@dataclass(frozen=True)
class ParsedPattern:
    raw: str
    name_glob: str
    domain_glob: str
    kv: Dict[str, str]
    specificity: int


def _split_tokens(text: str) -> List[str]:
    stripped = text.strip()
    if not stripped:
        return []
    try:
        return shlex.split(stripped)
    except ValueError:
        return stripped.split()


def parse_action(action: str) -> ParsedAction:
    """Parse an action like 'git.push repo=foo visibility=public'."""
    tokens = _split_tokens(action)
    if not tokens:
        raise ValueError("Action string cannot be empty")
    name = tokens[0]
    domain = name.split(".", 1)[0] if "." in name else name
    args: Dict[str, str] = {}
    for tok in tokens[1:]:
        if "=" in tok:
            k, v = tok.split("=", 1)
            args[k] = v
        else:
            args[tok] = "true"
    return ParsedAction(raw=action, name=name, domain=domain, args=args)


def _is_glob(s: str) -> bool:
    return any(ch in s for ch in ("*", "?", "["))


def parse_pattern(pattern: str) -> ParsedPattern:
    """Parse an action pattern like 'git.push visibility=public' or 'git.*' or '*'."""
    tokens = _split_tokens(pattern)
    if not tokens:
        raise ValueError("Pattern string cannot be empty")
    name_glob = tokens[0]
    domain_glob = name_glob.split(".", 1)[0] if "." in name_glob else name_glob
    kv: Dict[str, str] = {}
    for tok in tokens[1:]:
        if tok == "*":
            continue
        if "=" in tok:
            k, v = tok.split("=", 1)
            kv[k] = v
        else:
            kv[tok] = "true"

    if name_glob == "*":
        base = 0
    elif _is_glob(name_glob):
        base = 1
    else:
        base = 2

    kv_score = 0
    for v in kv.values():
        if v == "*":
            continue
        kv_score += 1 if _is_glob(v) else 2

    return ParsedPattern(
        raw=pattern,
        name_glob=name_glob,
        domain_glob=domain_glob,
        kv=kv,
        specificity=base + kv_score,
    )


def pattern_matches_action(pat: ParsedPattern, act: ParsedAction) -> bool:
    """Return True if parsed pattern matches parsed action."""
    if pat.name_glob != "*" and not fnmatchcase(act.name, pat.name_glob):
        return False
    for k, expected in pat.kv.items():
        if k not in act.args:
            return False
        actual = act.args[k]
        if expected != "*" and not fnmatchcase(actual, expected):
            return False
    return True


def _globs_overlap(g1: str, g2: str) -> bool:
    """Conservative, exact-for-common-patterns check whether two globs share a match."""
    if g1 == "*" or g2 == "*" or g1 == g2:
        return True
    if not _is_glob(g1) and not _is_glob(g2):
        return g1 == g2
    if not _is_glob(g1):
        return fnmatchcase(g1, g2)
    if not _is_glob(g2):
        return fnmatchcase(g2, g1)
    # Both contain wildcards: check domain prefix if dot-separated
    if "." in g1 and "." in g2:
        d1, v1 = g1.split(".", 1)
        d2, v2 = g2.split(".", 1)
        return _globs_overlap(d1, d2) and _globs_overlap(v1, v2)
    # Prefix/suffix compatibility for simple '*' globs
    p1 = g1.split("*", 1)[0]
    p2 = g2.split("*", 1)[0]
    if p1 and p2 and not (p1.startswith(p2) or p2.startswith(p1)):
        return False
    s1 = g1.rsplit("*", 1)[-1]
    s2 = g2.rsplit("*", 1)[-1]
    if s1 and s2 and not (s1.endswith(s2) or s2.endswith(s1)):
        return False
    return True


def patterns_overlap(p1: ParsedPattern, p2: ParsedPattern) -> bool:
    """Return True if there exists an action that could match both patterns."""
    if not _globs_overlap(p1.name_glob, p2.name_glob):
        return False
    common_keys = set(p1.kv.keys()) & set(p2.kv.keys())
    for k in common_keys:
        if not _globs_overlap(p1.kv[k], p2.kv[k]):
            return False
    return True


def glob_subset(narrow: str, broad: str) -> bool:
    """Return True if every string matched by 'narrow' is also matched by 'broad'."""
    if broad == "*" or narrow == broad:
        return True
    if narrow == "*":
        return False
    if not _is_glob(narrow):
        return fnmatchcase(narrow, broad)
    if "." in narrow and "." in broad:
        nd, nv = narrow.split(".", 1)
        bd, bv = broad.split(".", 1)
        return glob_subset(nd, bd) and glob_subset(nv, bv)
    return False


def pattern_narrows(narrow: ParsedPattern, broad: ParsedPattern) -> bool:
    """Return True if 'narrow' is at least as specific as 'broad' (narrow <= broad)."""
    if not glob_subset(narrow.name_glob, broad.name_glob):
        return False
    for k, bv in broad.kv.items():
        if bv == "*":
            continue
        if k not in narrow.kv:
            return False
        if not glob_subset(narrow.kv[k], bv):
            return False
    return True


def scope_overlap(s1: Sequence[str], s2: Sequence[str]) -> List[str]:
    """Return overlapping scope labels (or ['*'] if both wildcard)."""
    set1 = set(s1)
    set2 = set(s2)
    if "*" in set1 and "*" in set2:
        return ["*"]
    if "*" in set1:
        return sorted(set2)
    if "*" in set2:
        return sorted(set1)
    return sorted(set1 & set2)


def scope_subset(narrow: Sequence[str], broad: Sequence[str]) -> bool:
    """Return True if narrow scope is a subset of broad scope."""
    bset = set(broad)
    if "*" in bset:
        return True
    nset = set(narrow)
    if "*" in nset:
        return False
    return nset.issubset(bset)


def scope_specificity(items: Sequence[str]) -> int:
    """0 = wildcard '*', 1 = multi-target set, 2 = single exact target."""
    if "*" in items:
        return 0
    return 2 if len(items) == 1 else 1


def tuple_dominates(a: Tuple[int, int, int], b: Tuple[int, int, int]) -> bool:
    """Return True if specificity tuple a strictly dominates b componentwise."""
    return a[0] >= b[0] and a[1] >= b[1] and a[2] >= b[2] and a != b


def best_matching_pattern_spec(patterns: Iterable[str], act: ParsedAction) -> Optional[int]:
    """Return highest pattern specificity matching act, or None if no pattern matches."""
    best: Optional[int] = None
    for raw in patterns:
        parsed = parse_pattern(raw)
        if pattern_matches_action(parsed, act):
            if best is None or parsed.specificity > best:
                best = parsed.specificity
    return best
