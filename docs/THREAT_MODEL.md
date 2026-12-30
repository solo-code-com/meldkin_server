# Meldkin Threat Model

## 1. Scope and Data Flow

Meldkin connects AI web clients to local developer workspaces through a hosted relay:

```text
AI Web Client (Gemini / Claude / ChatGPT)
  -> HTTPS POST https://mcp.meldkin.com/mcp
  -> Cloudflare Edge (TLS termination)
  -> Cloudflare Tunnel
  -> meldkin-relay (Axum; OAuth 2.1 PKCE + DCR, /ws/client WebSocket hub, SQLite)
  -> WSS
  -> Desktop Client (meldkin-tauri + meldkin-desktop lib, same process)
  -> Local Workspace Roots
```

- **Repositories:** Client in `solo-code-com/meldkin_client`; server in `solo-code-com/meldkin_server`.
- **Local Dashboard:** Binds to `127.0.0.1` only.

## 2. Assets

- **Workspace data:** Workspace file contents, prompts, and tool outputs.
- **Authentication & session secrets:** OAuth access/refresh tokens, device tokens, and admin token.
- **Account credentials:** Account email and Argon2 password hash.
- **Server state:** Relay SQLite database and database backups.
- **Client configuration:** Desktop configuration storing `device_token`.

## 3. Trust Boundaries and Adversaries

- **Unauthenticated internet:** External attackers targeting `mcp.meldkin.com` or OAuth/DCR endpoints.
- **Authenticated tenant:** One authenticated user attempting to access or disrupt another tenant's sessions or devices.
- **Relay operator:** Curious or compromised operator with access to relay host memory, database, or backups.
- **Cloudflare edge:** Edge proxy terminating external TLS before forwarding via Cloudflare Tunnel.
- **Local machine / device:** Malicious local process on the user's machine, or a stolen device.
- **Supply chain:** Attacker targeting third-party dependencies or CI/CD workflows.

## 4. Implemented Controls

Only the controls listed below are implemented today.

### Relay
- **OAuth & DCR:** OAuth 2.1 with PKCE (`S256`), Dynamic Client Registration (DCR) with redirect-host allowlist and caps, per-IP DCR rate limit of `20/min`, and authorize CSRF cookie.
- **Passwords & token storage:** Argon2 password hashing; SHA-256 hashed device tokens, authorization codes, and refresh tokens.
- **Session & token lifecycle:** Refresh token rotation with token-family revocation on reuse (S2); `users.session_gen` epoch bumped on password change or reset to invalidate portal session cookies (S2); `oauth_gen` invalidation on revoke; `30 min` access token TTL; `30 days` refresh token TTL.
- **Abuse & resource limits:** Per-user and per-IP sliding-window rate limits; per-account device cap; hourly prune of expired database rows and devices revoked more than 30 days ago (S3 partial).
- **Data minimization:** Meta-only HTTP access logs and zero-payload logging; swap disabled on the production host so routed payloads remain in RAM only.
- **Encrypted backups (S9 partial):** `meldkin-relay backup <db> <out>` takes a consistent `VACUUM INTO` SQLite snapshot and seals it with AES-256-GCM (random 12-byte nonce, `MKBK1` header, 0600 permissions on Unix); `meldkin-relay restore <in> <out_db>` authenticates the tag, checks `PRAGMA integrity_check` and refuses to overwrite an existing destination; the key is supplied via `MELDKIN_BACKUP_KEY` (base64 32 bytes). The decrypted plaintext buffer is zeroized after writing and the temporary plaintext snapshot file is overwritten with zeros before removal.
- **Asymmetric access tokens:** Ed25519 (EdDSA) JWT signing with a key derived from `MELDKIN_JWT_SECRET` (overridable with env `MELDKIN_JWT_ED25519_SEED`, a base64 32-byte seed; when unset the key is derived from `MELDKIN_JWT_SECRET` for backward compatibility), `kid` header, public `GET /.well-known/jwks.json`, and legacy HS256 verification kept for previously issued tokens (S1).
- **Request limits:** Explicit `512 KB` HTTP body cap on relay routes and `512 KB` frame / `1 MB` message caps on the device WebSocket (S6 partial).
- **Persistent login lockout:** `login_attempts` table with exponential backoff after 5 failures (`60s` doubling to `1h` cap) keyed by IP+email for account login and IP for admin login, cleared on success and pruned after 24h (S7 partial). Optional admin TOTP (S7): when `MELDKIN_ADMIN_TOTP_SECRET` (base64, at least 16 bytes) is set, `POST /admin/login` also requires a 6-digit RFC 6238 code (30-second step, +/-1 window, HMAC-SHA1, constant-time compare) and replay of an accepted step is rejected through the `admin_totp_state` table.
- **Security response headers:** HSTS, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, X-Frame-Options and a strict Content-Security-Policy (`default-src 'none'`, `'self'`-only style/script, `frame-ancestors 'none'`) added on every relay response; portal/admin/consent CSS and the pair auto-submit script are served as external `/assets` files with no inline style or script (S6 partial).
- **Audit hash chain (S10 partial):** `audit_log` table stores security events chained by `prev_hash` and `entry_hash` (SHA-256 over `prev_hash`, `created_at`, `actor`, `action`, `target`); `verify_audit_chain` detects tampering; events cover account login, password change, device revoke/reactivate/delete, and admin login, `login_failed`, `user_plan`, `reset_password`, `feedback_delete`; no emails, IPs or tokens are stored; an admin-only page at `GET /admin/audit` shows the chain validity (entries count or tampering warning) and the latest 100 events with escaped fields and truncated entry hashes.

### Desktop
- **Filesystem isolation:** `PathGuard` canonicalization, sensitive-file blocklist, and symlink escape rejection; atomic file writes.
- **Output & command safety:** `SecretRedactor` applied to outputs; `150 KB` payload cap with redaction performed before truncation; safe git flags (such as `core.fsmonitor=false`).
- **Local dashboard hardening:** Loopback binding to `127.0.0.1` with `Host` header check, constant-time `x-dashboard-token` validation, and `Origin`/`Sec-Fetch-Site` mutation guard (S8).
- **Device token at rest (S3 partial):** On Windows the desktop `device_token` is stored in Windows Credential Manager as a generic credential (`meldkin-device-token-<device_id>`) and `config.json` contains no token; if the credential write fails it falls back to DPAPI (`device_token_dpapi`). Non-Windows keeps the plaintext field with `0600` file permissions. Legacy plaintext `config.json` still loads and migrates on next save. DPAPI output buffers are wiped before LocalFree and stale token strings are zeroized (zeroize crate) on clear/update; clearing the token also deletes the Credential Manager entry.

### Supply Chain and Transparency
- **CI & dependency checks:** Public source; GitHub Actions CI running `fmt`, `clippy -D warnings`, tests, and `cargo audit`; Dependabot weekly updates for Cargo, Docker, and Actions (Cargo major versions ignored); secret scanning and push protection.
- **Build & release provenance:** Services pin actions by commit SHA with `--locked` builds and `cargo-deny` (S5); GHCR public image built from tagged commits with provenance and SBOM attestations; CycloneDX SBOM attached to each release.
- **Runtime build verification:** `GET /version` returns the running version and build commit.
- **Deployment probe (S10 partial):** `scripts/probe_meldkin.py` runs read-only checks against the public relay (`/healthz`, `/version`, `/.well-known/jwks.json`, security response headers, and that `/admin/audit` redirects to `/admin/login`) and exits non-zero on any failure, with an optional `--webhook` notification, so it can be scheduled with cron or an uptime monitor.
- **Update manifest signing:** The client updater verifies an Ed25519 signature (pinned public key) over `SHA256SUMS.txt` before applying an update; the release workflow signs the manifest with the `UPDATE_SIGNING_KEY` secret (S4 partial; Authenticode installer signing pending).

## 5. Accepted Limits and Non-Goals

- **No end-to-end payload encryption:** TLS terminates at Cloudflare and at the relay, so JSON-RPC frames are visible in plaintext in relay RAM while routed. A relay-blind payload path (S11) is not implemented.
- **No third-party audit:** No external security audit has been conducted yet.
- **In-memory rate limiting:** Rate limiting is in-memory per relay instance plus a persistent login lockout table (S7 partial); optional admin TOTP is implemented and WebAuthn is not implemented yet.
- **Backup operations:** Encrypted snapshot and restore are implemented (S9 partial); scheduled offsite backups and backup key custody remain operator tasks, and no backup key is stored on the relay host by default.
- **No HSM/KMS:** Hardware security modules or managed KMS are not used.

## 6. Security Roadmap (Planned, Not Implemented)

| ID | Planned Control | Status |
|----|-----------------|--------|
| S1 | Asymmetric JWT / JWKS | Implemented (Ed25519 + JWKS, legacy HS256 verify, optional MELDKIN_JWT_ED25519_SEED override) |
| S3 | OS keychain device token storage | Partially implemented (Windows Credential Manager + DPAPI fallback, zeroization, rotation on re-pair; non-Windows OS keychain and periodic rotation pending) |
| S4 | Signed update manifest | Partially implemented (manifest signature done; Authenticode pending) |
| S6 | Build and edge hardening | Partially implemented (body/WebSocket caps, security headers and strict CSP done; CF Access and edge allowlists pending) |
| S7 | Persistent lockout and optional 2FA | Partially implemented (persistent backoff and optional admin TOTP done; WebAuthn pending) |
| S9 | Encrypted backups | Partially implemented (encrypted snapshot/restore CLI with tests; scheduled offsite backup and key custody pending) |
| S10 | Monitoring probes and tamper-evident audit log | Partially implemented (audit hash chain, admin audit page and probe script; scheduled alerting pending) |
| S11 | Relay-blind payload path | Planned |

## 7. Verification

- **Workspace tests:** `cargo test --workspace`
- **Repository security scan:** `python .github/scripts/security_scan.py .`
- **Deployed version check:** `curl https://mcp.meldkin.com/version` and compare the reported version/commit against the release tag.
- **Container verification:** Compare the deployed Docker image digest against the digest published in the GitHub release.
