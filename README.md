# Web Layer 7 Security Checker

A small Python command-line tool for low-impact HTTP security configuration checks on systems you own or are explicitly authorized to assess.

## First release scope

The first release makes one bounded HTTP request per run and reports observable configuration signals. It does not crawl, fuzz, exploit, brute-force, or generate load.

Checks planned for the first release:

- HTTPS use and Strict-Transport-Security (HSTS), when the target uses HTTPS.
- TLS certificate hostname/trust validation, expiry window, and negotiated TLS version (TLS 1.2 minimum).
- Content-Security-Policy (CSP) presence, wildcard sources, unsafe script directives, and missing fallback directives.
- X-Content-Type-Options, clickjacking protection through CSP `frame-ancestors` or X-Frame-Options, Referrer-Policy, and Permissions-Policy.
- Cookie attributes: Secure, HttpOnly, and SameSite.
- Broad CORS exposure, especially wildcard origins combined with credentials.
- CORS preflight origin handling, `Vary: Origin`, and HTTP methods advertised in response headers.
- Server and X-Powered-By banners that disclose implementation details.
- Known PHP branches past their security-support end date, based on the reported X-Powered-By header.
- Plain HTTP response detection and redirect destination origin checks for HTTPS upgrades/downgrades and unexpected host changes, without following the redirect.

These are configuration indicators, not proof that an application is secure or vulnerable. Findings will include severity, evidence, and a short remediation hint.
Version lifecycle data is maintained locally from the [official PHP unsupported-branches page](https://www.php.net/eol.php); verify any reported version against the actual server because banners can be stale or spoofed.

## Design

- Python 3.11 or newer; standard library only for the initial version.
- CLI entry point under `src/l7check/`.
- Separate HTTP collection, individual checks, and text/JSON reporting as the project grows.
- Conservative defaults: a short timeout, one request, no parallelism, and no redirect following.
- Only assess targets for which you have authorization. For a commercial product, use an approved staging environment or a written testing scope.

## Usage

Install the local package, then inspect one URL you are authorized to test:

```powershell
python -m pip install -e .
l7check https://example.com
l7check https://example.com --json
```

The per-connection timeout defaults to 5 seconds and can be set up to 15 seconds with `--timeout`.
For HTTPS, the tool makes one bounded TLS handshake, then sends one `GET` and one bodyless `OPTIONS` preflight; it does not read response bodies or follow redirects. The preflight uses a reserved `.invalid` origin and declares a harmless test header to trigger browser-style CORS handling; it does not execute any advertised method.
