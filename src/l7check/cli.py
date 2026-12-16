"""Command-line interface for one-request HTTP configuration checks."""

import argparse
import json
import sys
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener
from urllib.parse import urlsplit

from .checks import Finding, inspect_options, inspect_redirect, inspect_response
from .tls import inspect_tls


_CORS_PROBE_ORIGIN = "https://l7check.invalid"


class _NoRedirect(HTTPRedirectHandler):
    """Keep the initial version inside the exact host supplied by the user."""

    def redirect_request(self, request, response, code, message, headers, new_url):
        # Return no follow-up request; the redirect itself remains visible as a response.
        return None


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run low-impact HTTP security header checks.")
    parser.add_argument("url", help="One authorized HTTP(S) URL to inspect")
    parser.add_argument("--timeout", type=float, default=5.0, help="Per-connection timeout in seconds (default: 5, max: 15)")
    parser.add_argument("--json", action="store_true", help="Print findings as JSON")
    args = parser.parse_args()
    parts = urlsplit(args.url)
    if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username or parts.password:
        parser.error("URL must be HTTP(S), include a host, and must not contain credentials")
    try:
        # Reject malformed ports before opening a TLS or HTTP connection.
        parts.port
    except ValueError:
        parser.error("URL contains an invalid port")
    if not 0 < args.timeout <= 15:
        parser.error("--timeout must be greater than 0 and no more than 15 seconds")
    return args


def _render(findings: list[Finding], status: int | None, url: str, as_json: bool) -> None:
    """Print concise evidence and remediation without response bodies or cookie values."""
    if as_json:
        print(json.dumps({
            "url": url,
            "status": status,
            "findings": [finding.__dict__ for finding in findings],
        }, indent=2))
        return
    if status is None:
        print("HTTP status: unavailable")
    else:
        print(f"HTTP status: {status}")
    if not findings:
        print("No configured checks reported a finding.")
    for finding in findings:
        print(f"[{finding.severity.upper()}] {finding.check}: {finding.message}")
        print(f"  Evidence: {finding.evidence}")
        print(f"  Recommendation: {finding.recommendation}")


def _probe_options(opener, url: str, timeout: float) -> list[Finding]:
    """Send one safe preflight request and return its header findings."""
    request = Request(
        url,
        headers={
            "User-Agent": "l7check/0.1 (authorized configuration audit)",
            "Origin": _CORS_PROBE_ORIGIN,
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "x-l7check-probe",
        },
        method="OPTIONS",
    )
    try:
        # The custom probe header forces a preflight; no GET or other application request is sent.
        with opener.open(request, timeout=timeout) as response:
            return inspect_options(response, response.status, _CORS_PROBE_ORIGIN)
    except HTTPError as response:
        # HTTP 4xx responses can still contain useful Allow and CORS headers.
        findings = inspect_options(response, response.code, _CORS_PROBE_ORIGIN)
        response.close()
        return findings
    except (URLError, TimeoutError, OSError) as exc:
        # Keep an unavailable optional OPTIONS probe from hiding the main GET findings.
        return [Finding(
            "options_request_failed", "info", "OPTIONS probe could not be completed",
            f"Error: {exc}", "Check server support for OPTIONS if cross-origin access or method inventory matters.",
        )]


def main() -> int:
    """Fetch one response with bounded settings and report passive checks."""
    args = _parse_args()
    parts = urlsplit(args.url)
    tls_findings: list[Finding] = []
    if parts.scheme == "https":
        # Validate TLS before sending the HTTP request; stop if trust or protocol checks fail.
        tls_findings, tls_ok = inspect_tls(parts.hostname, parts.port or 443, args.timeout)
        if not tls_ok:
            _render(tls_findings, None, args.url, args.json)
            return 2

    request = Request(args.url, headers={"User-Agent": "l7check/0.1 (authorized configuration audit)"}, method="GET")
    opener = build_opener(_NoRedirect())
    try:
        # The response body is intentionally not read; this tool only needs response headers.
        with opener.open(request, timeout=args.timeout) as response:
            status = response.status
            findings = tls_findings + inspect_response(response, parts.scheme == "https")
            findings.extend(inspect_redirect(args.url, status, response.headers.get("Location")))
    except HTTPError as response:
        # HTTP errors and redirects still carry useful response headers for passive checks.
        status = response.code
        findings = tls_findings + inspect_response(response, parts.scheme == "https")
        findings.extend(inspect_redirect(args.url, status, response.headers.get("Location")))
        response.close()
    except (URLError, TimeoutError, OSError) as exc:
        print(f"Request failed: {exc}", file=sys.stderr)
        return 2

    # A separate, non-mutating OPTIONS probe checks method and CORS policy headers.
    findings.extend(_probe_options(opener, args.url, args.timeout))
    _render(findings, status, args.url, args.json)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
