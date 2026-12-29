# Memory Index

> Persistent cross-session memory for THIS project. The AI reads this at
> session start and writes to it via `/remember`. Starts blank — Solo-Code-
> CLI's own accumulated memory is never deployed into target projects.

## Project
- [project] (add your branch naming / workflow conventions here)

## Rules
- [rules] Load AGENTS.md for all behavior rules -> [[AGENTS.md]]

## Decisions
- Public client split: `F:\Project\meldkin` (public server repo with `meldkin-relay`, `deploy/`, `website/`) exports client-only workspace to `F:\Project\meldkin_client` (`solo-code-com/meldkin_client`) via `python scripts/export_public_client.py --out F:\Project\meldkin_client`.
- Curated MIT skills: 65 skills in `skills-catalog/` (8 `default_enabled: true`).

## Operations
- Host-specific deployment details are kept in `.kilo/memory/local-ops.md` (gitignored, not published).
