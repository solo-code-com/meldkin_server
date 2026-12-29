# Transparency — What the Relay Can and Cannot See

This document describes exactly what `crates/meldkin-relay` stores, logs, and processes, and how to verify it in the source.

## What the relay stores in SQLite

- Account email and argon2 password hash
- Device IDs and device names
- Device token hashes
- OAuth client IDs and redirect URIs
- Hashed auth codes and refresh tokens
- Allowed root paths metadata
- Daily usage counters
- Optional feedback text that a user submits

## What the relay never logs or persists

- MCP request and response payloads
- File contents
- Prompts and tool outputs

HTTP access logs contain only method, path, status and latency. Hub logs contain `user_id`, `device_id` and connection metadata only.

## Honest boundary

TLS terminates at Cloudflare and at the relay, so JSON-RPC frames are in memory in plaintext while being routed between the AI web client and the desktop client. They are not written to disk and not logged by the relay. The relay host disables swap, so JSON-RPC frames are not written to disk even by paging. End-to-end payload encryption is not implemented yet and is listed as a roadmap item.

## How to verify

1. Read `crates/meldkin-relay/src/hub/mcp_http.rs` and `crates/meldkin-relay/src/hub/state.rs`; logging is metadata-only (`tracing` calls in the hub emit `user_id`, `device_id`, connection metadata and status/latency, never JSON-RPC payloads).
2. Run the relay integration tests: `cargo test --workspace`. The end-to-end test `full_oauth_pkce_and_mcp_over_websocket_e2e` sends a canary payload through the relay and asserts it appears in no captured log line and in no SQLite database or WAL file bytes.
3. Compare the deployed image commit with a commit on GitHub `main`. The image is published on `ghcr.io/solo-code-com/meldkin-relay`, the GitHub Release notes carry its digest, OCI provenance and a CycloneDX SBOM are attached, and `GET /version` reports the commit the image was built from (`MELDKIN_BUILD_COMMIT`, set from the deployed git commit).
4. Build the image yourself: `cd deploy && docker compose up -d --build`.
