"""Low-impact TLS certificate and negotiated-protocol checks."""

from datetime import datetime, timezone
import socket
import ssl

from .checks import Finding


def inspect_tls(host: str, port: int, timeout: float) -> tuple[list[Finding], bool]:
    """Validate one TLS connection and report certificate lifetime and protocol."""
    # Use the platform trust store and hostname validation, and require modern TLS.
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2

    try:
        # A single bounded handshake is enough to read the peer certificate without an HTTP request.
        with socket.create_connection((host, port), timeout=timeout) as raw_socket:
            with context.wrap_socket(raw_socket, server_hostname=host) as tls_socket:
                certificate = tls_socket.getpeercert()
                negotiated_version = tls_socket.version() or "unknown"
    except ssl.SSLCertVerificationError as exc:
        # A verification failure can mean an expired, untrusted, or hostname-mismatched certificate.
        reason = getattr(exc, "verify_message", None) or str(exc)
        return [Finding(
            "tls_certificate_invalid", "high", "TLS certificate validation failed",
            f"Host: {host}; reason: {reason}",
            "Install a currently valid certificate for this hostname with a complete trusted chain.",
        )], False
    except ssl.SSLError as exc:
        # This can indicate a protocol or cipher mismatch; it is not proof of one specific cause.
        return [Finding(
            "tls_handshake_failed", "medium", "TLS 1.2 or newer could not be negotiated",
            f"Host: {host}; TLS error: {exc}",
            "Review the server TLS configuration and confirm modern clients can connect.",
        )], False
    except (TimeoutError, socket.timeout):
        # Keep a TLS timeout distinct from an invalid certificate or protocol failure.
        return [Finding(
            "tls_timeout", "info", "TLS handshake timed out",
            f"Host: {host}; timeout: {timeout:g} seconds",
            "Retry from the expected network and check whether the HTTPS endpoint is reachable.",
        )], False
    except OSError as exc:
        # DNS and connection errors are reachability signals, not certificate findings.
        return [Finding(
            "tls_connection_error", "info", "Could not open a TLS connection",
            f"Host: {host}; error: {exc}",
            "Check DNS, the HTTPS port, and network access to this host.",
        )], False

    # The certificate has passed trust-chain, validity, and hostname checks at this point.
    expiry_timestamp = ssl.cert_time_to_seconds(certificate["notAfter"])
    expiry = datetime.fromtimestamp(expiry_timestamp, tz=timezone.utc)
    remaining = expiry - datetime.now(timezone.utc)
    days_remaining = remaining.days

    # Alert earlier for certificates close to expiry so renewal has time to propagate.
    if days_remaining < 0:
        severity = "high"
        message = "TLS certificate is expired"
        recommendation = "Replace the expired certificate and verify automatic renewal."
    elif days_remaining <= 7:
        severity = "high"
        message = f"TLS certificate expires in {days_remaining} days"
        recommendation = "Renew the certificate immediately and verify automatic renewal."
    elif days_remaining <= 30:
        severity = "medium"
        message = f"TLS certificate expires in {days_remaining} days"
        recommendation = "Schedule certificate renewal and confirm the renewed chain is served."
    else:
        severity = "info"
        message = "TLS certificate validation succeeded"
        recommendation = "Keep certificate renewal monitored."

    return [Finding(
        "tls_certificate", severity, message,
        f"Host: {host}; TLS: {negotiated_version}; expires: {expiry.isoformat()}; "
        "hostname and trust-chain validation: passed",
        recommendation,
    )], True
