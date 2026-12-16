"""Command-line interface for one-request HTTP configuration checks."""

import argparse
import json
import sys
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener
from urllib.parse import urlsplit

from .checks import Finding, inspect_redirect, inspect_response


class _NoRedirect(HTTPRedirectHandler):
    """Keep the initial version inside the exact host supplied by the user."""

    def redirect_request(self, request, response, code, message, headers, new_url):
        # Return no follow-up request; the redirect itself remains visible as a response.
        return None


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run low-impact HTTP security header checks.")
    parser.add_argument("url", help="One authorized HTTP(S) URL to inspect")
    parser.add_argument("--timeout", type=float, default=5.0, help="Request timeout in seconds (default: 5, max: 15)")
    parser.add_argument("--json", action="store_true", help="Print findings as JSON")
    args = parser.parse_args()
    parts = urlsplit(args.url)
    if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username or parts.password:
        parser.error("URL must be HTTP(S), include a host, and must not contain credentials")
    if not 0 < args.timeout <= 15:
        parser.error("--timeout must be greater than 0 and no more than 15 seconds")
    return args


def _render(findings: list[Finding], status: int, url: str, as_json: bool) -> None:
    """Print concise evidence and remediation without response bodies or cookie values."""
    if as_json:
        print(json.dumps({
            "url": url,
            "status": status,
            "findings": [finding.__dict__ for finding in findings],
        }, indent=2))
        return
    print(f"HTTP status: {status}")
    if not findings:
        print("No configured checks reported a finding.")
    for finding in findings:
        print(f"[{finding.severity.upper()}] {finding.check}: {finding.message}")
        print(f"  Evidence: {finding.evidence}")
        print(f"  Recommendation: {finding.recommendation}")


def main() -> int:
    """Fetch one response with bounded settings and report passive checks."""
    args = _parse_args()
    parts = urlsplit(args.url)
    request = Request(args.url, headers={"User-Agent": "l7check/0.1 (authorized configuration audit)"}, method="GET")
    opener = build_opener(_NoRedirect())
    try:
        # The response body is intentionally not read; this tool only needs response headers.
        with opener.open(request, timeout=args.timeout) as response:
            status = response.status
            findings = inspect_response(response, parts.scheme == "https")
            findings.extend(inspect_redirect(args.url, status, response.headers.get("Location")))
    except HTTPError as response:
        # HTTP errors and redirects still carry useful response headers for passive checks.
        status = response.code
        findings = inspect_response(response, parts.scheme == "https")
        findings.extend(inspect_redirect(args.url, status, response.headers.get("Location")))
        response.close()
    except (URLError, TimeoutError, OSError) as exc:
        print(f"Request failed: {exc}", file=sys.stderr)
        return 2

    _render(findings, status, args.url, args.json)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
