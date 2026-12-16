"""Passive checks over a single HTTP response."""

from dataclasses import dataclass
from datetime import date
from http.client import HTTPResponse
import re


# PHP end-of-security-support dates from the official PHP lifecycle page.
# Review this small table periodically; unknown branches are not classified.
PHP_SECURITY_EOL = {
    "8.6": "2030-12-31",
    "8.5": "2029-12-31",
    "8.4": "2028-12-31",
    "8.3": "2027-12-31",
    "8.2": "2026-12-31",
    "8.1": "2025-12-31",
    "8.0": "2023-11-26",
    "7.4": "2022-11-28",
    "7.3": "2021-12-06",
    "7.2": "2020-11-30",
    "7.1": "2019-12-01",
    "7.0": "2019-01-10",
    "5.6": "2018-12-31",
    "5.5": "2016-07-21",
    "5.4": "2015-09-03",
    "5.3": "2014-08-14",
}


@dataclass
class Finding:
    """One observable security configuration signal."""

    check: str
    severity: str
    message: str
    evidence: str
    recommendation: str


def _header(response: HTTPResponse, name: str) -> str | None:
    """Read a response header without depending on header-name casing."""
    return response.headers.get(name)


def inspect_response(response: HTTPResponse, is_https: bool) -> list[Finding]:
    """Return low-impact findings based only on response headers."""
    findings: list[Finding] = []

    # HSTS only applies to HTTPS responses, so do not flag an HTTP response for its absence.
    if is_https and not _header(response, "Strict-Transport-Security"):
        findings.append(Finding(
            "hsts", "medium", "HSTS header is missing", "Strict-Transport-Security: absent",
            "Enable HSTS after confirming HTTPS works across the intended hostnames.",
        ))

    # These headers are useful hardening signals; their presence alone cannot prove correct policy.
    simple_headers = [
        ("Content-Security-Policy", "csp", "medium", "Define a restrictive Content-Security-Policy."),
        ("X-Content-Type-Options", "content_type_options", "low", "Set X-Content-Type-Options: nosniff."),
        ("Referrer-Policy", "referrer_policy", "low", "Choose a Referrer-Policy that limits unwanted referrer data."),
        ("Permissions-Policy", "permissions_policy", "info", "Set a Permissions-Policy for browser features the product does not need."),
    ]
    for header_name, check_name, severity, recommendation in simple_headers:
        value = _header(response, header_name)
        if not value:
            findings.append(Finding(
                check_name, severity, f"{header_name} header is missing", f"{header_name}: absent", recommendation,
            ))

    # Either CSP frame-ancestors or X-Frame-Options can provide clickjacking protection.
    csp = _header(response, "Content-Security-Policy") or ""
    x_frame = _header(response, "X-Frame-Options")
    if "frame-ancestors" not in csp.lower() and not x_frame:
        findings.append(Finding(
            "clickjacking", "medium", "No framing protection header was observed",
            "CSP frame-ancestors: absent; X-Frame-Options: absent",
            "Set a suitable CSP frame-ancestors directive or X-Frame-Options policy.",
        ))

    # A wildcard CSP source can weaken policy; this simple signal needs human review.
    if csp and any(token == "*" for token in csp.split()):
        findings.append(Finding(
            "csp_wildcard", "low", "CSP contains a wildcard source", "Content-Security-Policy contains a '*' source",
            "Review wildcard sources and replace them with the smallest required source list.",
        ))

    # Flag broad cross-origin sharing, with a higher concern when credentials are also allowed.
    cors_origin = _header(response, "Access-Control-Allow-Origin")
    cors_credentials = (_header(response, "Access-Control-Allow-Credentials") or "").lower()
    if cors_origin == "*":
        findings.append(Finding(
            "cors_wildcard", "low", "CORS allows every origin",
            f"Access-Control-Allow-Origin: *; Access-Control-Allow-Credentials: {cors_credentials or 'absent'}",
            "Restrict allowed origins to the product's documented trusted origins.",
        ))

    # Cookie attributes are checked independently; the response body and cookie values are never logged.
    for cookie in response.headers.get_all("Set-Cookie", []):
        cookie_name = cookie.split("=", 1)[0].strip() or "unnamed cookie"
        attributes = cookie.lower()
        for attribute, recommendation in [
            ("secure", "Mark cookies Secure when they are sent over HTTPS."),
            ("httponly", "Mark session cookies HttpOnly unless client-side script access is required."),
            ("samesite", "Set an appropriate SameSite value for this cookie."),
        ]:
            # Match cookie attributes as semicolon-delimited tokens, not substrings in values.
            present = any(part.strip().split("=", 1)[0] == attribute for part in attributes.split(";"))
            if not present:
                findings.append(Finding(
                    f"cookie_{attribute}", "low", f"Cookie '{cookie_name}' lacks {attribute.title()}",
                    f"Set-Cookie for {cookie_name}: {attribute} absent",
                    recommendation,
                ))

    # Server banners can help fingerprint infrastructure; report the value as evidence for review.
    for header_name in ("Server", "X-Powered-By"):
        value = _header(response, header_name)
        if value:
            findings.append(Finding(
                "banner_disclosure", "info", f"{header_name} reveals implementation details",
                f"{header_name}: {value}", "Consider removing or minimizing version and platform details.",
            ))

    # Treat a version banner as a lead to verify, since proxies can leave stale or spoofed values.
    powered_by = _header(response, "X-Powered-By") or ""
    version_match = re.fullmatch(r"\s*PHP\s*/?\s*(\d+)\.(\d+)(?:\.\d+)?\s*", powered_by, re.IGNORECASE)
    if version_match:
        branch = f"{version_match.group(1)}.{version_match.group(2)}"
        eol_text = PHP_SECURITY_EOL.get(branch)
        if eol_text and date.today() >= date.fromisoformat(eol_text):
            findings.append(Finding(
                "php_eol", "medium", f"X-Powered-By reports PHP {branch}, past security support",
                f"X-Powered-By: {powered_by}; PHP security support ended {eol_text}",
                "Verify the actual runtime version and plan migration to a currently supported PHP branch. "
                "This response header may be stale or spoofed.",
            ))

    return findings
