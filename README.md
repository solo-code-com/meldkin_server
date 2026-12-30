# Meldkin Server

Meldkin Server is a stateless MCP relay that lets AI web clients such as Gemini, Claude and ChatGPT use tools on the user's local machine through the open-source desktop client at https://github.com/solo-code-com/meldkin_client. It exposes a single MCP endpoint: `https://mcp.meldkin.com/mcp`.

## What is in this repo

| Path | Description |
| --- | --- |
| `crates/meldkin-relay` | Axum relay with OAuth 2.1 PKCE + dynamic client registration, WebSocket hub, stateless `/mcp` endpoint, SQLite store |
| `crates/meldkin-protocol` | Shared wire types |
| `crates/meldkin-desktop` and `crates/meldkin-tauri` | Desktop client source mirrored to the public client repo |
| `website` | Cloudflare Pages landing page and waitlist worker |
| `deploy` | Docker Compose, reference nginx config and `deploy/env.example` |
| `docs/WIRE_PROTOCOL.md` | Wire contract between the desktop client and the relay |

Note: `.kilo`, `.agents`, `.gemini`, `.opencode`, `.github/scripts` and `tools` are the Solo-Code agent harness automation, not runtime code.

## Self-host quick start

```bash
cp deploy/env.example deploy/.env
# Set a long random MELDKIN_JWT_SECRET in deploy/.env (at least 32 bytes)
cd deploy
export MELDKIN_BUILD_COMMIT=$(git rev-parse --short HEAD)
docker compose up -d --build
curl http://127.0.0.1:8088/healthz
curl http://127.0.0.1:8088/version
```

The relay registers `GET /healthz`, which returns `ok`, and `GET /version`, which returns JSON with `version` and `commit`. The `commit` value comes from the `MELDKIN_BUILD_COMMIT` build arg (default `unknown`).

## Build and test

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python .github/scripts/security_scan.py .
```

## Verified releases

- Container images are published to `ghcr.io/solo-code-com/meldkin-relay` with tags `vX.Y.Z`, `sha-<commit>` and `latest`, built by GitHub Actions from the tagged commit with `MELDKIN_BUILD_COMMIT` set to that commit SHA. The build publishes OCI provenance and SBOM attestations.
- Each GitHub Release attaches a CycloneDX SBOM (`meldkin-relay-vX.Y.Z-sbom.cdx.json`) and prints the exact image digest in its notes.
- To check the live deployment: `curl https://mcp.meldkin.com/version` returns JSON with `version` and `commit`; `commit` must equal the tagged commit on `main`.
- Deployment procedure: tag `vX.Y.Z` on `main` -> Publish workflow builds and pushes the image -> the host pulls the image by digest (`MELDKIN_RELAY_IMAGE=ghcr.io/solo-code-com/meldkin-relay@sha256:<digest> docker compose up -d --no-build` in `deploy/`) -> verify `/version`.
- Host hardening: the relay host runs with swap disabled so payloads stay in RAM only; secrets live only in `deploy/.env` (`chmod 600`); SSH is key-only.

## Security and transparency

See [SECURITY.md](SECURITY.md) for vulnerability reporting and deployment security notes, [TRANSPARENCY.md](TRANSPARENCY.md) for what the relay can and cannot see, and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the assets, trust boundaries and accepted limits.

## License

MIT — see [LICENSE](LICENSE).
