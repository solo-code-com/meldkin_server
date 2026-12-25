# Memory Index

> Persistent cross-session memory for THIS project. The AI reads this at
> session start and writes to it via `/remember`. Starts blank — Solo-Code-
> CLI's own accumulated memory is never deployed into target projects.

## Project
- [project] (add your branch naming / workflow conventions here)

## Rules
- [rules] Load AGENTS.md for all behavior rules -> [[AGENTS.md]]

## Decisions
- Public client split: `F:\Project\meldkin` (private monorepo with `meldkin-relay`, `deploy/`, `website/`) exports client-only workspace to `F:\Project\meldkin_client` (`solo-code-com/meldkin_client`) via `python scripts/export_public_client.py --out F:\Project\meldkin_client`.
- Curated MIT skills: 65 skills in `skills-catalog/` (8 `default_enabled: true`).

## Operations Runbook (Backend & Website)
- **VPS Relay (`https://mcp.meldkin.com`):**
  - Host: `root@REDACTED_HOST` (`/opt/meldkin`, compose in `/opt/meldkin/deploy`, SQLite DB `/opt/meldkin/data/meldkin-relay.db`, backups `/opt/meldkin/backups/`).
  - Company boundary: NEVER touch the 8 `company_*` containers or company Nginx configs.
  - Deploy update: stream `git archive --format=tar.gz` to VPS and extract into `/opt/meldkin` (preserves `deploy/.env`, `data/`, `backups/`), then `cd /opt/meldkin/deploy && docker compose up -d --build`.
  - Daily backup cron: `0 3 * * *` (Python `sqlite3.backup()`, 14-day retention).
  - Create Beta Invite Code: `docker exec meldkin-relay meldkin-relay create-invite --max-uses <N> --ttl-days <D> --label "<tag>"`
  - Query Relay stats (users, devices, active/revoked, invites usage, oauth clients): run read-only `python3 -c "import sqlite3 ..."` against `/opt/meldkin/data/meldkin-relay.db` (never print password hashes, token hashes, or secrets).
  - Health checks: `https://mcp.meldkin.com/healthz` and `https://mcp.meldkin.com/beta/register`.
- **Landing Page & Waitlist (`https://meldkin.com`):**
  - Cloudflare Pages project: `meldkin-website`, production branch: `meldkin landingpages`.
  - Deploy command (MUST run inside `website/` so `functions/` bundle uploads): `npx wrangler pages deploy . --project-name meldkin-website --branch="meldkin landingpages" --commit-dirty=true`.
  - Waitlist KV (`WAITLIST_KV`, id `6e7ca271200542389328743548127609`):
    - List keys: `npx wrangler kv key list --namespace-id=6e7ca271200542389328743548127609 --prefix="waitlist:"`
    - Read entry: `npx wrangler kv key get --namespace-id=6e7ca271200542389328743548127609 "<key>"`
