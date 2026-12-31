# fleet-rule-lattice

A shared, typed, checkable **constitution** for a fleet of AI agents running on one machine — with verbatim owner provenance, automatic conflict detection, pre-action gating, cryptographic hash-chained authorization receipts, and retroactive drift analysis.

Zero external dependencies. Pure Python 3.9+ standard library backed by concurrent-safe SQLite (WAL mode).

## What's Novel vs. Shared-Memory Tools

Shared-memory tools for AI agents (such as KoalaFix, CtxCloud, Jetpost, and Mem0) store **unstructured facts and notes** for semantic retrieval. That solves recall, not governance.

When multiple agents share a machine, prose memories fail in predictable ways:
- Two notes contradict each other silently, and whichever one the retriever ranks higher wins.
- A rule relayed secondhand by another bot overrides a direct instruction from the owner.
- Nobody can prove *which* rule authorized a push, spend, or deletion after the fact.
- When a policy tightens, you cannot tell which past actions would now be blocked.

`fleet-rule-lattice` turns standing rules into a **formal, checkable lattice**:

| Capability | Shared-Memory Tools | `fleet-rule-lattice` |
| --- | --- | --- |
| Storage model | Unstructured text / vector chunks | Append-only typed rules with verbatim quote, timestamp, provenance, scope, modality, and expiry |
| Conflict handling | Silent retrieval ambiguity | Automatic conflict detection on `add` (contradictions, supersession cycles, relayed vs. direct owner) |
| Ordering | Embedding similarity | Partial order by specificity, direct-vs-relayed authority, recency, and explicit supersession |
| Enforcement | Prompt suggestion | Machine-usable pre-action gate (`ALLOW=0`, `NEEDS_APPROVAL=2`, `DENY=3`), fail-closed on risky domains |
| Auditability | None | SHA-256 hash-chained receipts binding every decision to the exact rule text hashes |
| Policy drift | None | `lattice diff --since DATE` computes a retroactive impact map of flipped past receipts |
| Hosting | Third-party cloud server | Local SQLite WAL file, safe for concurrent writers, zero network calls |

## Architecture

```text
Owner / Bot CLI
   │
   ├── lattice add       ──▶ Cycle Check + Conflict Detector ──▶ Append-only `rules` + `rule_index`
   ├── lattice check     ──▶ Lattice Dominance Resolver      ──▶ Hash-chained `receipts` (exit 0/2/3)
   ├── lattice audit     ──▶ Full SHA-256 Chain Verifier     ──▶ "Which rule allowed X?" / "What did R allow?"
   ├── lattice diff      ──▶ Retroactive Re-evaluator        ──▶ Flipped past receipts impact map
   └── lattice export    ──▶ Effective Rule Compiler         ──▶ Session-start Markdown brief per bot
```

### Lattice Resolution Order
For any `(bot, action)` pair at timestamp `at`:
1. **Active filter:** keep rules with `given_at <= at`, not expired (`expires_at > at`), and not superseded by an active rule.
2. **Empty-lattice safety:** if no rule matches, risky domains (`git`, `posting`, `money`, `publishing`, `deletion`, `email`, `shell`, `secrets`) default to **`DENY`**; non-risky domains default to `ALLOW`.
3. **Provenance authority:** direct `owner` rules always outrank `relayed` rules.
4. **Specificity partial order:** narrower `(bot_scope, domain_scope, action_pattern)` dominates broader scope.
5. **Tie-breaking:** equal or incomparable specificity breaks by `given_at` recency; an exact timestamp tie fails closed (`MUST_NOT` > `REQUIRES_APPROVAL` > `MUST` > `MAY`).

## Quickstart (30 Seconds)

```bash
git clone https://github.com/BenFrohman/fleet-rule-lattice.git
cd fleet-rule-lattice

# Run the synthetic dry-run demo
python3 examples/demo.py

# Run the full test suite
python3 -m unittest discover -s tests -v
```

Optional editable install (exposes `lattice` on your `PATH`):

```bash
pip install -e . --no-build-isolation
```

Or run the standalone CLI directly with zero installation:

```bash
python3 scripts/lattice --db ./my-fleet.db init
```

## CLI Reference

Set `LATTICE_DB=/path/to/lattice.db` or pass `--db <path>` on every command. Add `--json` for machine-readable output.

```bash
# 1. Initialize a database
python3 scripts/lattice --db fleet.db init

# 2. Add a rule with verbatim owner quote and provenance
python3 scripts/lattice --db fleet.db add \
  --id R-001 \
  --quote "Public git pushes always require explicit owner approval." \
  --modality REQUIRES_APPROVAL \
  --bots "*" \
  --domains "git" \
  --pattern "git.push visibility=public" \
  --source owner

# 3. Pre-action check (exit codes: 0=ALLOW, 2=NEEDS_APPROVAL, 3=DENY)
python3 scripts/lattice --db fleet.db check \
  --bot builder-bot \
  --action "git.push repo=demo visibility=public"

# 4. Verify the cryptographic receipt chain
python3 scripts/lattice --db fleet.db audit --verify

# 5. Query audit history
python3 scripts/lattice --db fleet.db audit --action "git.push"
python3 scripts/lattice --db fleet.db audit --rule R-001

# 6. Retroactive drift analysis
python3 scripts/lattice --db fleet.db diff --since 2026-01-01

# 7. Export a session-start Markdown brief for one bot
python3 scripts/lattice --db fleet.db export --bot builder-bot
```

## Verified Benchmarks

Measured locally via `python3 examples/benchmark.py` on Python 3.13.5 (SQLite WAL mode):

| Metric | Measured Result |
| --- | --- |
| `check` latency at 1,000 rules (no receipt / with receipt) | **0.542 ms** / **1.145 ms** (median) |
| `check` latency at 10,000 rules (no receipt / with receipt) | **0.554 ms** / **1.158 ms** (median) |
| Conflict detection on `add` at 1,000 / 10,000 rules | **1.601 ms** / **10.807 ms** (median) |
| Full SHA-256 audit verification of 10,000 receipts | **137.12 ms** (`valid=True`) |
| Synthetic demo conflicts caught (`examples/demo.py`) | **3 / 3** (contradiction, relayed-vs-direct, cycle) |

Reproduce these numbers on your own machine:

```bash
python3 examples/benchmark.py
```

## Repository Layout

- `src/fleet_rule_lattice/` — zero-dependency Python package (`models.py`, `patterns.py`, `store.py`, `cli.py`)
- `scripts/lattice` — standalone executable CLI wrapper
- `skill/SKILL.md` — drop-in agent skill for fleet integration
- `examples/demo.py` — 30-second synthetic dry-run demo
- `examples/benchmark.py` — reproducible 1k/10k rule and 10k receipt benchmark
- `tests/test_lattice.py` — automated `unittest` suite (16 tests covering ties, cycles, expiry, relayed vs. direct, tamper detection, 10 concurrent writers, Unicode, empty-lattice risky-domain deny, and retroactive diff flips)
- `.github/workflows/ci.yml` — automated CI (runs on `ubuntu-24.04` Python 3.9 & 3.12 matrix for public repos, and self-hosted runner while private)

## License

MIT — see [LICENSE](LICENSE).
