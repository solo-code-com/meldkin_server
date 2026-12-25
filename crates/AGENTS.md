# Meldkin Workspace Rules

Rules for all code inside `crates/` and `skills-catalog/`. This file supplements the root Solo-Code harness `AGENTS.md` without modifying it.

## Project Boundaries

- **Read-only reference:** Never modify files in `gemini-neon-bridge`. Treat it strictly as a read-only reference for safety patterns (`buildGitArgs`, `writeFileAtomic`, dashboard `Host` + token verification).
- **Single MCP endpoint:** The relay exposes one stateless endpoint (`POST /mcp`). Never encode `user_id` or `device_id` in the URL path.
- **Pragmatic Rust:** Prefer clear, maintainable code over complex lifetime gymnastics. Using `Arc<T>`, `String`, and `.clone()` for small metadata/config is encouraged. Avoid `unsafe` unless strictly necessary and documented.

## Security & Logging Invariants

- **Zero-payload logging:** Never log MCP request/response payloads at any log level (including errors). Log metadata only: `user_id`, `device_id`, `tool_name`, `latency_ms`, `payload_bytes`, `status`.
- **Connection identity checks:** In `meldkin-relay`, removal on WebSocket close must verify `entry.conn_id == closing_conn_id`, and `McpResponse` routing must verify `(user_id, device_id, conn_id)`.
- **Path & secret hygiene:** In `meldkin-desktop`, canonicalize paths against allowed roots, block symlink escapes and sensitive files (`.env`, private keys, credentials), redact secret patterns before returning tool output, and write files atomically (`.tmp` then rename).
- **Safe git execution:** Always invoke `git` with `-c core.fsmonitor=false -c core.quotepath=false -c core.pager=cat --no-pager` (plus `--no-ext-diff --no-textconv` for `diff`).
- **Loopback dashboard:** Bind strictly to `127.0.0.1`, validate `Host` header, and compare `x-dashboard-token` in constant time.

## Quality Gates (Required Before Every Commit)

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python .github/scripts/security_scan.py .
```

Use atomic commits per logical unit and end commit messages with:
`Co-Authored-By: Solo-Code <admin@solo-code.com>`
