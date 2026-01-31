"""TLS/SSL inspection utilities for network diagnostics.

This module provides TLS certificate inspection and handshake analysis
for diagnosing SSL/TLS connectivity issues.
"""

from __future__ import annotations

import logging
import socket
import ssl
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from netsnoop.core.validation import validate_timeout

logger = logging.getLogger(__name__)


@dataclass
class CertificateInfo:
    """Information about a TLS certificate.

    Attributes:
        subject: Certificate subject fields as a dictionary.
        issuer: Certificate issuer fields as a dictionary.
        subject_alt_names: List of Subject Alternative Names (SANs).
        not_before: Certificate validity start date in ISO format.
        not_after: Certificate validity end date in ISO format.
        is_self_signed: Whether the certificate is self-signed.
    """

    subject: Dict[str, str]
    issuer: Dict[str, str]
    subject_alt_names: List[str]
    not_before: Optional[str]
    not_after: Optional[str]
    is_self_signed: bool


@dataclass
class TlsReport:
    """Report containing results of a TLS inspection.

    Attributes:
        target: The target endpoint that was inspected (host:port).
        server_name: The SNI hostname used for the connection.
        handshake_ms: TLS handshake time in milliseconds.
        tls_version: Negotiated TLS version (e.g., "TLSv1.3").
        cipher: Negotiated cipher suite as (name, protocol, bits).
        certificate: Certificate information, if available.
        errors: List of errors encountered during inspection.
        warnings: List of warnings (e.g., expiring certificate).
    """

    target: str
    server_name: str
    handshake_ms: Optional[float]
    tls_version: Optional[str]
    cipher: Optional[Tuple[str, str, int]]
    certificate: Optional[CertificateInfo]
    errors: List[str]
    warnings: List[str]


def _parse_name(entries: Tuple[Tuple[str, str], ...]) -> Dict[str, str]:
    """Parse X.509 name entries into a dictionary.

    Args:
        entries: Tuple of (key, value) pairs from certificate subject/issuer.

    Returns:
        A dictionary mapping field names to values.
    """
    return {key: value for key, value in entries}


def _format_time(value: Optional[str]) -> Optional[str]:
    """Format a certificate timestamp to ISO format.

    Args:
        value: Certificate timestamp string (e.g., "Jan 01 00:00:00 2024 GMT").

    Returns:
        ISO formatted timestamp, or the original value if parsing fails.
    """
    if not value:
        return None
    try:
        parsed = datetime.strptime(value, "%b %d %H:%M:%S %Y %Z")
        return parsed.replace(tzinfo=timezone.utc).isoformat()
    except ValueError:
        return value


def _extract_certificate(peer_cert: Optional[dict]) -> Optional[CertificateInfo]:
    """Extract certificate information from a peer certificate dictionary.

    Args:
        peer_cert: Certificate dictionary from SSLSocket.getpeercert().

    Returns:
        A CertificateInfo object, or None if no certificate.
    """
    if not peer_cert:
        return None

    subject_entries = peer_cert.get("subject", [])
    issuer_entries = peer_cert.get("issuer", [])
    subject = _parse_name(tuple(entry[0] for entry in subject_entries)) if subject_entries else {}
    issuer = _parse_name(tuple(entry[0] for entry in issuer_entries)) if issuer_entries else {}
    subject_alt_names = [alt[1] for alt in peer_cert.get("subjectAltName", [])]

    return CertificateInfo(
        subject=subject,
        issuer=issuer,
        subject_alt_names=subject_alt_names,
        not_before=_format_time(peer_cert.get("notBefore")),
        not_after=_format_time(peer_cert.get("notAfter")),
        is_self_signed=subject == issuer and bool(subject),
    )


def _validate_certificate(hostname: str, peer_cert: Optional[dict]) -> List[str]:
    """Validate that a certificate is valid for the given hostname.

    Args:
        hostname: The expected hostname.
        peer_cert: Certificate dictionary from SSLSocket.getpeercert().

    Returns:
        A list of validation error messages.
    """
    if not peer_cert:
        return ["no peer certificate"]

    # Manual hostname validation (ssl.match_hostname removed in Python 3.12+)
    # Check subject alternative names first
    san_list = [name for typ, name in peer_cert.get("subjectAltName", []) if typ == "DNS"]
    if hostname in san_list:
        return []

    # Check subject CN as fallback
    subject = peer_cert.get("subject", ())
    for rdn in subject:
        for name_type, value in rdn:
            if name_type == "commonName" and value == hostname:
                return []

    # Hostname doesn't match
    valid_names = san_list or [cn for rdn in subject for typ, cn in rdn if typ == "commonName"]
    if valid_names:
        return [f"hostname '{hostname}' doesn't match certificate ({', '.join(valid_names)})"]
    return ["certificate has no valid hostname"]


def _check_expiration(peer_cert: Optional[dict]) -> List[str]:
    """Check if a certificate is expired.

    Args:
        peer_cert: Certificate dictionary from SSLSocket.getpeercert().

    Returns:
        A list of warning messages if the certificate is expired.
    """
    if not peer_cert:
        return []

    warnings: List[str] = []
    try:
        not_after_raw = peer_cert.get("notAfter")
        if not not_after_raw:
            return warnings
        expiry = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        if expiry < datetime.now(timezone.utc):
            warnings.append("certificate expired")
    except Exception as exc:  # pylint: disable=broad-except
        logger.debug("Failed to parse certificate expiration: %s", exc)
    return warnings


def _parse_endpoint(endpoint: str) -> Tuple[str, int]:
    """Parse an endpoint string into host and port.

    Args:
        endpoint: Endpoint in "host:port" or "[ipv6]:port" format.

    Returns:
        A tuple of (host, port).

    Raises:
        ValueError: If the endpoint format is invalid.
    """
    if endpoint.startswith("["):
        if "]" not in endpoint:
            raise ValueError("Invalid IPv6 endpoint")
        host, remainder = endpoint[1:].split("]", 1)
        if not remainder.startswith(":"):
            raise ValueError("Endpoint must include a port")
        port_raw = remainder[1:]
    else:
        if ":" not in endpoint:
            raise ValueError("Endpoint must be in host:port format")
        host, port_raw = endpoint.rsplit(":", 1)
    return host, int(port_raw)


def tls_inspect(endpoint: str, timeout: float = 5.0, server_name: Optional[str] = None) -> TlsReport:
    """Inspect TLS configuration and certificate of an endpoint.

    Connects to the endpoint, performs a TLS handshake, and collects information
    about the certificate and connection parameters.

    Note:
        This function uses CERT_OPTIONAL and check_hostname=False intentionally.
        As a diagnostic tool, it needs to inspect certificates even when they
        don't match the hostname (e.g., testing with IP addresses, inspecting
        misconfigured servers, or analyzing certificate issues). The certificate
        validation is performed manually and reported as errors in the result.

    Args:
        endpoint: Target in "host:port" format.
        timeout: Connection timeout in seconds.
        server_name: Optional SNI hostname (defaults to host from endpoint).

    Returns:
        A TlsReport containing connection and certificate information.

    Raises:
        ValueError: If the endpoint format is invalid or timeout is not greater than 0.
    """
    validate_timeout(timeout)
    host, port = _parse_endpoint(endpoint)
    server_hostname = server_name or host

    logger.debug("TLS inspection of %s (server_name=%s)", endpoint, server_hostname)

    start = time.time()
    tls_version: Optional[str] = None
    cipher: Optional[Tuple[str, str, int]] = None
    peer_cert: Optional[dict] = None
    errors: List[str] = []
    warnings: List[str] = []

    handshake_ms: Optional[float] = None
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            logger.debug("TCP connection established to %s:%s", host, port)
            # Use CERT_OPTIONAL and check_hostname=False intentionally for diagnostic purposes.
            # This allows us to inspect certificates that may not match the hostname,
            # which is essential for debugging certificate issues, testing with IP addresses,
            # or analyzing misconfigured servers. We perform manual validation and report
            # any issues as errors in the TlsReport.
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_OPTIONAL
            with context.wrap_socket(sock, server_hostname=server_hostname) as tls_sock:
                handshake_ms = (time.time() - start) * 1000
                tls_version = tls_sock.version()
                cipher = tls_sock.cipher()
                peer_cert = tls_sock.getpeercert()
                logger.info(
                    "TLS handshake with %s succeeded using %s (%.1fms)",
                    server_hostname, tls_version, handshake_ms
                )
    except socket.timeout:
        errors.append("handshake timed out")
    except ssl.SSLError as exc:
        logger.error("TLS handshake failed for %s: %s", server_hostname, exc)
        errors.append(f"TLS handshake failed: {exc}")
    except Exception as exc:  # pylint: disable=broad-except
        logger.exception("TLS inspection failed: %s", exc)
        errors.append(str(exc))

    if errors and peer_cert is None:
        return TlsReport(
            target=endpoint,
            server_name=server_hostname,
            handshake_ms=handshake_ms,
            tls_version=tls_version,
            cipher=cipher,
            certificate=None,
            errors=errors,
            warnings=warnings,
        )

    cert_info = _extract_certificate(peer_cert)
    errors.extend(_validate_certificate(server_hostname, peer_cert))
    warnings.extend(_check_expiration(peer_cert))

    return TlsReport(
        target=endpoint,
        server_name=server_hostname,
        handshake_ms=handshake_ms,
        tls_version=tls_version,
        cipher=cipher,
        certificate=cert_info,
        errors=errors,
        warnings=warnings,
    )
