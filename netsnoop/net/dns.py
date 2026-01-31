"""DNS resolution utilities for network diagnostics.

This module provides functions for forward and reverse DNS lookups.
"""

from __future__ import annotations

import logging
import socket
import time
from typing import Dict, List, Optional

from netsnoop.core.result import Result
from netsnoop.core.validation import validate_timeout

logger = logging.getLogger(__name__)


def _family_label(family: int) -> str:
    """Convert a socket address family constant to a readable label.

    Args:
        family: Socket address family (e.g., socket.AF_INET, socket.AF_INET6).

    Returns:
        A string label: "ipv4", "ipv6", or the numeric value as a string.
    """
    if family == socket.AF_INET6:
        return "ipv6"
    if family == socket.AF_INET:
        return "ipv4"
    return str(family)


def resolve_host(target: str, timeout: float = 3.0, family_hint: Optional[int] = None) -> Result:
    """Resolve a hostname to its IP addresses.

    Note: The timeout parameter is accepted for API consistency but cannot be
    applied to socket.getaddrinfo() as it does not support timeout. The actual
    resolution time depends on system DNS configuration and network conditions.

    Args:
        target: The hostname to resolve.
        timeout: Timeout in seconds (for API consistency; not applied to DNS lookup).
        family_hint: Optional address family preference (4 for IPv4, 6 for IPv6).

    Returns:
        A Result object containing resolved addresses or error information.

    Raises:
        ValueError: If timeout is not greater than 0.
    """
    validate_timeout(timeout)
    logger.debug("Resolving host: %s (family_hint=%s)", target, family_hint)

    start = time.time()
    result = Result(status="ok", target=target)

    try:
        family = socket.AF_UNSPEC
        if family_hint == 4:
            family = socket.AF_INET
        elif family_hint == 6:
            family = socket.AF_INET6

        addrinfo = socket.getaddrinfo(target, None, family=family, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        logger.warning("DNS resolution failed for %s: %s", target, exc)
        result.add_error(str(exc))
        return result
    finally:
        result.latency_ms = (time.time() - start) * 1000

    addresses: List[Dict[str, str]] = []
    for family, _, _, canonname, sockaddr in addrinfo:
        ip = str(sockaddr[0])
        entry = {
            "address": ip,
            "family": _family_label(family),
        }
        if canonname:
            entry["canonical_name"] = canonname
        addresses.append(entry)

    logger.debug("Resolved %s to %d addresses", target, len(addresses))
    result.details = {"addresses": addresses}
    return result


def reverse_lookup(ip_address: str, timeout: float = 3.0) -> Result:
    """Perform a reverse DNS lookup on an IP address.

    Note: The timeout parameter is accepted for API consistency but cannot be
    applied to socket.getnameinfo() as it does not support timeout. The actual
    resolution time depends on system DNS configuration and network conditions.

    Args:
        ip_address: The IP address to look up.
        timeout: Timeout in seconds (for API consistency; not applied to DNS lookup).

    Returns:
        A Result object containing the resolved hostname or error information.

    Raises:
        ValueError: If timeout is not greater than 0.
    """
    validate_timeout(timeout)
    logger.debug("Reverse lookup for: %s", ip_address)

    start = time.time()
    result = Result(status="ok", target=ip_address)

    try:
        host, _ = socket.getnameinfo((ip_address, 0), 0)
    except (socket.herror, socket.gaierror, OSError) as exc:
        logger.warning("Reverse lookup failed for %s: %s", ip_address, exc)
        result.add_error(str(exc))
    finally:
        result.latency_ms = (time.time() - start) * 1000

    if result.status == "ok":
        logger.debug("Reverse lookup %s -> %s", ip_address, host)
        result.details = {"host": host}
    return result
