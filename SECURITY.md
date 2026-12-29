# Security Policy — Meldkin Server

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories on `solo-code-com/meldkin_server`.

## Supported Versions

The supported version is `main`.

## Scope

In scope:

- Relay endpoints (`/mcp`, `/ws/client`, OAuth and account routes)
- OAuth 2.1 PKCE flow and dynamic client registration
- Rate limiting
- HTTP security headers
- The desktop client (reported in the client repo: `solo-code-com/meldkin_client`)

## Deployment Notes

- The relay is reached through Cloudflare (tunnel or proxy).
- Rate limiting keys on `CF-Connecting-IP`.
- Postgres/SQLite data stays in `/opt/meldkin/data` on the operator host.
