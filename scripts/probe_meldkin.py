#!/usr/bin/env python3
"""Hourly deployment probe for the public Meldkin service.

Runs five read-only checks against a deployed relay, prints one line per check
and a final summary line, and exits 0 when every check passes or 1 when any
check fails, so cron or an uptime monitor can alert on the exit code. With
`--webhook`, a failed run POSTs a small JSON summary to that URL.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import ssl
import sys
import urllib.error
import urllib.request

DEFAULT_BASE_URL = "https://mcp.meldkin.com"
DEFAULT_TIMEOUT = 10.0
USER_AGENT = "meldkin-deploy-probe/1"
REDIRECT_STATUSES = frozenset({302, 303, 307})


class _ProbeError(RuntimeError):
    """A check could not obtain a usable response; reported as FAIL."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Surface a 3xx as HTTPError instead of following its Location."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener(no_redirect: bool = False) -> urllib.request.OpenerDirector:
    # create_default_context() verifies the certificate chain and hostname.
    handlers: list[urllib.request.BaseHandler] = [
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
    ]
    if no_redirect:
        handlers.append(_NoRedirectHandler())
    return urllib.request.build_opener(*handlers)


def _get(
    url: str, timeout: float, no_redirect: bool = False
) -> tuple[int, object, bytes]:
    """GET `url`; an HTTP error status is returned, not raised, so callers see it."""
    request = urllib.request.Request(
        url, method="GET", headers={"User-Agent": USER_AGENT}
    )
    try:
        with _opener(no_redirect=no_redirect).open(request, timeout=timeout) as response:
            return response.getcode(), response.headers, response.read()
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read()
        except OSError:
            body = b""
        headers = exc.headers
        status = exc.code
        exc.close()
        return status, headers, body


def _fetch_json(url: str, timeout: float) -> object:
    status, _headers, body = _get(url, timeout)
    if status != 200:
        raise _ProbeError(f"HTTP {status} from {url}")
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _ProbeError(f"invalid JSON from {url}: {exc}") from exc


def _ci_get(mapping: object, name: str) -> object:
    """Case-insensitive key lookup for headers (HTTPMessage) and JSON objects."""
    items = getattr(mapping, "items", None)
    if items is None:
        return None
    target = name.lower()
    for key, value in items():
        if str(key).lower() == target:
            return value
    return None


def _header_contains(headers: object, name: str, needle: str) -> bool:
    value = _ci_get(headers, name)
    return isinstance(value, str) and needle.lower() in value.lower()


def _header_equals(headers: object, name: str, expected: str) -> bool:
    value = _ci_get(headers, name)
    return isinstance(value, str) and value.strip().lower() == expected.lower()


def check_healthz(args: argparse.Namespace) -> tuple[bool, str]:
    url = f"{args.base_url}/healthz"
    status, _headers, body = _get(url, args.timeout)
    if status != 200:
        return False, f"HTTP {status} from {url}"
    text = body.decode("utf-8", errors="replace").strip()
    if text != "ok":
        return False, f"body {text!r} is not 'ok'"
    return True, "HTTP 200 body 'ok'"


def check_version(args: argparse.Namespace) -> tuple[bool, str]:
    url = f"{args.base_url}/version"
    payload = _fetch_json(url, args.timeout)
    if not isinstance(payload, dict):
        return False, "payload is not a JSON object"
    version = _ci_get(payload, "version")
    commit = _ci_get(payload, "commit")
    if not isinstance(version, str) or not version.strip():
        return False, "version is missing or empty"
    if not isinstance(commit, str) or not commit.strip():
        return False, "commit is missing or empty"
    if args.expect_version is not None and version != args.expect_version:
        return False, f"version {version!r} does not match expected {args.expect_version!r}"
    return True, f"version={version} commit={commit}"


def check_jwks(args: argparse.Namespace) -> tuple[bool, str]:
    url = f"{args.base_url}/.well-known/jwks.json"
    payload = _fetch_json(url, args.timeout)
    if not isinstance(payload, dict):
        return False, "payload is not a JSON object"
    keys = _ci_get(payload, "keys")
    if not isinstance(keys, list) or not keys or not isinstance(keys[0], dict):
        return False, "keys[0] is missing or not an object"
    key = keys[0]
    for field, expected in (("kty", "OKP"), ("crv", "Ed25519"), ("alg", "EdDSA")):
        got = _ci_get(key, field)
        if got != expected:
            return False, f"keys[0].{field} is {got!r}, expected {expected!r}"
    for field in ("x", "kid"):
        got = _ci_get(key, field)
        if not isinstance(got, str) or not got.strip():
            return False, f"keys[0].{field} is missing or empty"
    return True, "Ed25519/EdDSA public key present"


def check_headers(args: argparse.Namespace) -> tuple[bool, str]:
    url = f"{args.base_url}/healthz"
    status, headers, _body = _get(url, args.timeout)
    if status != 200:
        return False, f"HTTP {status} from {url}"
    problems = []
    if not _header_contains(headers, "Strict-Transport-Security", "max-age=31536000"):
        problems.append("Strict-Transport-Security")
    if not _header_equals(headers, "X-Content-Type-Options", "nosniff"):
        problems.append("X-Content-Type-Options")
    if not _header_equals(headers, "Referrer-Policy", "no-referrer"):
        problems.append("Referrer-Policy")
    if not _header_contains(headers, "Content-Security-Policy", "default-src 'none'"):
        problems.append("Content-Security-Policy")
    if not _header_equals(headers, "X-Frame-Options", "DENY"):
        problems.append("X-Frame-Options")
    if problems:
        return False, "missing or wrong: " + ", ".join(problems)
    return True, "all 5 security headers present"


def check_admin_guard(args: argparse.Namespace) -> tuple[bool, str]:
    url = f"{args.base_url}/admin/audit"
    status, headers, _body = _get(url, args.timeout, no_redirect=True)
    if status == 404:
        return True, "HTTP 404 (admin disabled)"
    if status in REDIRECT_STATUSES:
        location = _ci_get(headers, "Location")
        if isinstance(location, str) and "/admin/login" in location:
            return True, f"HTTP {status} -> {location}"
        return False, f"HTTP {status} redirected to unexpected location {location!r}"
    return False, f"HTTP {status} is not a redirect to /admin/login or a 404"


CHECKS = (
    ("healthz", check_healthz),
    ("version", check_version),
    ("jwks", check_jwks),
    ("headers", check_headers),
    ("admin_guard", check_admin_guard),
)


def _one_line(text: str, limit: int = 200) -> str:
    flat = " ".join(str(text).split())
    return flat if len(flat) <= limit else flat[: limit - 3] + "..."


def _post_webhook(url: str, summary: str, timeout: float) -> None:
    """Best-effort failure notification; a webhook failure never changes the verdict."""
    payload = json.dumps({"text": summary}).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
    )
    with contextlib.suppress(Exception):
        with _opener().open(request, timeout=timeout):
            pass


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="probe_meldkin.py",
        description=(
            "Deployment probe for the public Meldkin service: exits 0 when every "
            "check passes and 1 when any check fails."
        ),
    )
    parser.add_argument(
        "--base-url",
        default=DEFAULT_BASE_URL,
        help=f"service base URL (default: {DEFAULT_BASE_URL})",
    )
    parser.add_argument(
        "--expect-version",
        default=None,
        metavar="VERSION",
        help="fail the version check unless /version reports this exact version",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        metavar="SECONDS",
        help=f"per-request timeout in seconds (default: {DEFAULT_TIMEOUT:g})",
    )
    parser.add_argument(
        "--webhook",
        default=None,
        metavar="URL",
        help="POST {'text': '<summary>'} to this URL when the probe fails",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    args.base_url = args.base_url.rstrip("/")

    failed: list[str] = []
    for name, check in CHECKS:
        try:
            ok, detail = check(args)
        except _ProbeError as exc:
            ok, detail = False, str(exc)
        except Exception as exc:  # noqa: BLE001 - one broken check must not stop the rest
            ok, detail = False, f"{type(exc).__name__}: {exc}"
        print(f"{'OK' if ok else 'FAIL'} {name}: {_one_line(detail)}")
        if not ok:
            failed.append(name)

    if failed:
        summary = f"probe FAILED ({len(failed)} checks)"
        print(summary)
        if args.webhook:
            _post_webhook(
                args.webhook,
                f"meldkin {summary}: {', '.join(failed)}",
                args.timeout,
            )
        return 1

    print("probe OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
