---
name: fleet-rule-lattice
description: Operate fleet-rule-lattice as a shared constitution for multi-agent fleets — load a bot's active rule brief at session start, run pre-action checks before risky actions, detect rule conflicts on add, and audit hash-chained authorization receipts.
---

# Fleet Rule Lattice Skill

Use `lattice` before any risky action (`git`, `posting`, `money`, `publishing`, `deletion`, `email`, `shell`, `secrets`) and whenever recording a new standing rule from the owner.

## Session Start
Export and read your bot's active rule brief:
```bash
lattice --db "$LATTICE_DB" export --bot "<your-bot-name>"
```

## Pre-Action Check (Mandatory Before Risky Actions)
Run `lattice check` before executing a risky action:
```bash
lattice --db "$LATTICE_DB" check --bot "<your-bot-name>" --action "git.push repo=demo visibility=public"
```
Honor the exit code:
- `0` (`ALLOW`): proceed; the authorization receipt is already logged.
- `2` (`NEEDS_APPROVAL`): stop and ask the owner for explicit approval.
- `3` (`DENY`): do not execute the action.

## Recording a New Rule
Always preserve the owner's verbatim quote and provenance:
```bash
lattice --db "$LATTICE_DB" add \
  --quote "Never push public repositories without my explicit approval." \
  --modality REQUIRES_APPROVAL \
  --bots "*" \
  --domains "git" \
  --pattern "git.push visibility=public" \
  --source owner
```
- If the rule was relayed by another bot, pass `--source relayed --relayed-by "<bot>"`. Direct owner rules always outrank relayed rules.
- If `lattice add` refuses with a conflict, show both verbatim quotes to the owner and resolve with `--supersedes <OLD_RULE_ID>`. Never pass `--force` unless the owner explicitly asked to override a conflict.

## Auditing & Drift
- Verify hash-chained receipts: `lattice --db "$LATTICE_DB" audit --verify`
- Check retroactive policy flips: `lattice --db "$LATTICE_DB" diff --since 2026-01-01`
