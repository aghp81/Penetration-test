# Web Layer 7 Security Checker

A small Python command-line tool for low-impact HTTP security configuration checks on systems you own or are explicitly authorized to assess.

## First release scope

The first release makes one bounded HTTP request per run and reports observable configuration signals. It does not crawl, fuzz, exploit, brute-force, or generate load.

Checks planned for the first release:

- HTTPS use and Strict-Transport-Security (HSTS), when the target uses HTTPS.
- Content-Security-Policy (CSP) presence and a few obvious risky directives.
- X-Content-Type-Options, clickjacking protection through CSP `frame-ancestors` or X-Frame-Options, Referrer-Policy, and Permissions-Policy.
- Cookie attributes: Secure, HttpOnly, and SameSite.
- Broad CORS exposure, especially wildcard origins combined with credentials.
- Server and X-Powered-By banners that disclose implementation details.
- Redirect status visibility, without automatically following the redirect.

These are configuration indicators, not proof that an application is secure or vulnerable. Findings will include severity, evidence, and a short remediation hint.

## Design

- Python 3.11 or newer; standard library only for the initial version.
- CLI entry point under `src/l7check/`.
- Separate HTTP collection, individual checks, and text/JSON reporting as the project grows.
- Conservative defaults: a short timeout, one request, no parallelism, and no redirect following.
- Only assess targets for which you have authorization. For a commercial product, use an approved staging environment or a written testing scope.

## Usage

The command-line interface is being added in the initial implementation step.
