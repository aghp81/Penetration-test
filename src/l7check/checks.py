"""Passive checks over a single HTTP response."""

from dataclasses import dataclass
from datetime import date
from http.client import HTTPResponse
import re
from urllib.parse import urljoin, urlsplit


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


def _parse_csp(policy: str) -> dict[str, list[str]]:
    """Parse directive names and sources for simple CSP quality signals."""
    directives: dict[str, list[str]] = {}
    for raw_directive in policy.split(";"):
        parts = raw_directive.strip().split()
        if parts:
            # Browsers ignore later duplicate directives, so keep the first one for review.
            directives.setdefault(parts[0].lower(), parts[1:])
    return directives


def inspect_redirect(source_url: str, status: int, location: str | None) -> list[Finding]:
    """Inspect HTTP availability or a redirect destination without following it."""
    source = urlsplit(source_url)
    is_redirect = status in {301, 302, 303, 307, 308}
    if not is_redirect:
        # An HTTP response without a redirect means this endpoint did not force HTTPS.
        if source.scheme == "http":
            return [Finding(
                "http_without_https_redirect", "medium",
                "HTTP endpoint responded without redirecting to HTTPS",
                f"HTTP status: {status}; requested scheme: http",
                "Serve the site over HTTPS and redirect HTTP requests to the HTTPS origin.",
            )]
        return []
    if not location:
        return [Finding(
            "redirect_location_missing", "info", "Redirect response has no Location header",
            f"HTTP status: {status}; Location: absent",
            "Check the redirect response configuration.",
        )]

    # Resolve relative Location values against the original URL, but only report its origin.
    destination = urlsplit(urljoin(source_url, location))
    if destination.scheme not in {"http", "https"} or not destination.hostname:
        return []
    try:
        destination_port = destination.port
    except ValueError:
        return []

    destination_host = destination.hostname.rstrip(".").lower()
    source_host = (source.hostname or "").rstrip(".").lower()
    display_host = f"[{destination_host}]" if ":" in destination_host else destination_host
    default_port = 443 if destination.scheme == "https" else 80
    destination_origin = f"{destination.scheme}://{display_host}"
    if destination_port and destination_port != default_port:
        destination_origin += f":{destination_port}"
    evidence = f"HTTP status: {status}; destination origin: {destination_origin}"
    findings: list[Finding] = []

    # HTTPS-to-HTTP redirects can expose the next request to network observation or tampering.
    if source.scheme == "https" and destination.scheme == "http":
        findings.append(Finding(
            "redirect_downgrade", "medium", "HTTPS redirect points to an HTTP destination", evidence,
            "Keep the redirect destination on HTTPS and review the redirect configuration.",
        ))
    elif source.scheme == "http" and destination.scheme == "https":
        findings.append(Finding(
            "redirect_https_upgrade", "info", "HTTP redirect upgrades to HTTPS", evidence,
            "No action is needed for this redirect; confirm the HTTPS destination is the intended host.",
        ))

    # A different host may be intentional, so surface it for scope and destination review.
    if destination_host != source_host:
        findings.append(Finding(
            "redirect_cross_host", "info", "Redirect points to a different host", evidence,
            "Confirm that the destination host is expected and within the approved assessment scope.",
        ))

    return findings


def inspect_options(response: HTTPResponse, status: int, probe_origin: str) -> list[Finding]:
    """Inspect method and CORS headers from a harmless OPTIONS preflight response."""
    findings: list[Finding] = []
    allow = response.headers.get("Allow", "")
    cors_methods = response.headers.get("Access-Control-Allow-Methods", "")
    advertised_methods = {
        method.strip().upper()
        for value in (allow, cors_methods)
        for method in value.split(",")
        if method.strip()
    }

    # Advertised methods are inventory signals; OPTIONS does not prove that a method is usable.
    if advertised_methods:
        findings.append(Finding(
            "http_methods", "info", "Server advertises HTTP methods",
            f"Allow: {allow or 'absent'}; Access-Control-Allow-Methods: {cors_methods or 'absent'}",
            "Confirm each advertised method is needed and protected by the application's authorization checks.",
        ))

    # A reserved test origin reveals whether the server reflects arbitrary origins in its CORS policy.
    allowed_origin = response.headers.get("Access-Control-Allow-Origin", "").strip()
    credentials = response.headers.get("Access-Control-Allow-Credentials", "").strip().lower()
    if allowed_origin == "*":
        findings.append(Finding(
            "cors_preflight_wildcard", "low", "OPTIONS response allows every CORS origin",
            "Access-Control-Allow-Origin: *",
            "Confirm wildcard access is intended for this resource; public APIs may require it.",
        ))
    elif allowed_origin == probe_origin:
        severity = "medium" if credentials == "true" else "low"
        findings.append(Finding(
            "cors_origin_reflection", severity, "OPTIONS response reflects the test origin",
            f"Access-Control-Allow-Origin: {allowed_origin}; "
            f"Access-Control-Allow-Credentials: {credentials or 'absent'}",
            "Verify the origin is checked against an explicit trusted-origin allowlist.",
        ))

        # Dynamic origin responses should vary by Origin so shared caches do not reuse them incorrectly.
        vary_values = {
            value.strip().lower()
            for value in response.headers.get("Vary", "").split(",")
            if value.strip()
        }
        if "origin" not in vary_values and "*" not in vary_values:
            findings.append(Finding(
                "cors_vary_missing", "low", "Reflected CORS response does not vary by Origin",
                f"Vary: {response.headers.get('Vary', 'absent')}",
                "Add Vary: Origin when the allowed-origin response header depends on the request origin.",
            ))

    # A rejected OPTIONS method is informational; servers can implement CORS by other means.
    if status >= 400 and not allowed_origin:
        findings.append(Finding(
            "options_not_supported", "info", "OPTIONS preflight was not accepted",
            f"HTTP status: {status}",
            "Review CORS behavior in the application or gateway if cross-origin browser access is required.",
        ))

    return findings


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
    directives = _parse_csp(csp) if csp else {}
    x_frame = _header(response, "X-Frame-Options")
    if "frame-ancestors" not in csp.lower() and not x_frame:
        findings.append(Finding(
            "clickjacking", "medium", "No framing protection header was observed",
            "CSP frame-ancestors: absent; X-Frame-Options: absent",
            "Set a suitable CSP frame-ancestors directive or X-Frame-Options policy.",
        ))

    # A wildcard CSP source can broaden policy; this simple signal needs human review.
    if any(source == "*" for sources in directives.values() for source in sources):
        findings.append(Finding(
            "csp_wildcard", "low", "CSP contains a wildcard source", "Content-Security-Policy contains a '*' source",
            "Review wildcard sources and replace them with the smallest required source list.",
        ))

    if csp:
        # default-src is the fallback for object-src, but base-uri has no such fallback.
        if "object-src" not in directives and "default-src" not in directives:
            findings.append(Finding(
                "csp_object_src_missing", "low", "CSP has no object-src or default-src directive",
                "Content-Security-Policy: object-src and default-src absent",
                "Set object-src 'none' unless the application needs embedded plugin content.",
            ))
        if "base-uri" not in directives:
            findings.append(Finding(
                "csp_base_uri_missing", "low", "CSP has no base-uri directive",
                "Content-Security-Policy: base-uri absent",
                "Set base-uri to 'self' or 'none' if compatible with the application.",
            ))

        # Use script-src or its default-src fallback when reviewing inline-script allowances.
        script_sources = directives.get("script-src", directives.get("default-src", []))
        normalized_sources = {source.lower() for source in script_sources}
        has_nonce_or_hash = any(
            source.strip("'").startswith(("nonce-", "sha256-", "sha384-", "sha512-"))
            for source in normalized_sources
        )
        if "'unsafe-inline'" in normalized_sources and not has_nonce_or_hash:
            findings.append(Finding(
                "csp_unsafe_inline", "medium", "CSP permits inline scripts without a nonce or hash",
                "script-src/default-src contains 'unsafe-inline' and no nonce/hash source",
                "Prefer nonce- or hash-based script allowances over 'unsafe-inline'.",
            ))
        if "'unsafe-eval'" in normalized_sources:
            findings.append(Finding(
                "csp_unsafe_eval", "low", "CSP permits eval-like JavaScript execution",
                "script-src/default-src contains 'unsafe-eval'",
                "Remove 'unsafe-eval' if the application and its dependencies can run without it.",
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
