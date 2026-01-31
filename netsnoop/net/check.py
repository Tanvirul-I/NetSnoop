"""Comprehensive connectivity check utilities.

This module provides a multi-step connectivity check that verifies DNS resolution,
TCP connectivity, TLS handshake, and HTTP response in sequence.
"""

from __future__ import annotations

import asyncio
import logging
import socket
import ssl
import time
from dataclasses import dataclass
from typing import Dict, List, Optional
from urllib.parse import urlparse

from netsnoop.core.async_utils import async_timeout
from netsnoop.core.validation import validate_timeout

logger = logging.getLogger(__name__)


@dataclass
class CheckStep:
    """Represents a single step in a connectivity check.

    Attributes:
        name: The name of the check step (e.g., "dns", "tcp:443", "tls", "http").
        status: The result status ("ok" or "error").
        detail: Additional information about the step result.
        latency_ms: Time taken for this step in milliseconds, if available.
    """

    name: str
    status: str
    detail: str
    latency_ms: Optional[float]


@dataclass
class CheckReport:
    """Report containing results of a comprehensive connectivity check.

    Attributes:
        target: The original target that was checked.
        steps: List of CheckStep objects representing each check performed.
        resolved: List of IP addresses the target resolved to.
    """

    target: str
    steps: List[CheckStep]
    resolved: List[str]

    def to_dict(self) -> Dict[str, object]:
        """Convert the report to a dictionary for JSON serialization.

        Returns:
            A dictionary representation of the report.
        """
        return {
            "target": self.target,
            "steps": [step.__dict__ for step in self.steps],
            "resolved": self.resolved,
        }


async def _resolve(target: str, timeout: float, family_hint: Optional[int]) -> List[str]:
    """Resolve a hostname to IP addresses asynchronously.

    Args:
        target: The hostname to resolve.
        timeout: Resolution timeout in seconds.
        family_hint: Optional address family preference (4 or 6).

    Returns:
        A list of resolved IP addresses.
    """
    loop = asyncio.get_running_loop()
    family = socket.AF_UNSPEC
    if family_hint == 4:
        family = socket.AF_INET
    elif family_hint == 6:
        family = socket.AF_INET6

    addrinfo = await async_timeout(loop.getaddrinfo(target, None, family=family), timeout)
    addresses: List[str] = []
    for _family, _, _, _, sockaddr in addrinfo:
        address, *_ = sockaddr
        addresses.append(address)
    return addresses


async def _tcp_connect(address: str, port: int, timeout: float) -> float:
    """Establish a TCP connection and measure latency.

    Args:
        address: The IP address to connect to.
        port: The TCP port to connect to.
        timeout: Connection timeout in seconds.

    Returns:
        Connection latency in milliseconds.
    """
    start = time.time()
    reader, writer = await async_timeout(asyncio.open_connection(address, port), timeout)
    try:
        return (time.time() - start) * 1000
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:  # pylint: disable=broad-except
            pass


async def _tls_handshake(host: str, port: int, timeout: float) -> float:
    """Perform a TLS handshake and measure latency.

    Args:
        host: The hostname for SNI.
        port: The TCP port to connect to.
        timeout: Handshake timeout in seconds.

    Returns:
        Handshake latency in milliseconds.
    """
    context = ssl.create_default_context()
    start = time.time()
    reader, writer = await async_timeout(
        asyncio.open_connection(host=host, port=port, ssl=context, server_hostname=host),
        timeout,
    )
    try:
        return (time.time() - start) * 1000
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:  # pylint: disable=broad-except
            pass


async def _http_head(url: str, timeout: float) -> float:
    """Send an HTTP HEAD request and measure response time.

    Args:
        url: The URL to request.
        timeout: Request timeout in seconds.

    Returns:
        Response time in milliseconds.
    """
    parsed = urlparse(url)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    use_ssl = parsed.scheme == "https"
    host = parsed.hostname or ""
    target = parsed.path or "/"

    start = time.time()
    reader, writer = await async_timeout(
        asyncio.open_connection(
            host=host,
            port=port,
            ssl=ssl.create_default_context() if use_ssl else None,
            server_hostname=host if use_ssl else None,
        ),
        timeout,
    )
    try:
        request = f"HEAD {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        writer.write(request.encode())
        await writer.drain()
        await async_timeout(reader.read(1024), timeout)
        return (time.time() - start) * 1000
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:  # pylint: disable=broad-except
            pass


async def run_check(
    target: str,
    tcp_port: Optional[int],
    http_url: Optional[str],
    timeout: float,
    family_hint: Optional[int],
) -> CheckReport:
    """Run a comprehensive connectivity check.

    Performs a series of connectivity checks in order: DNS resolution,
    TCP connection, TLS handshake (for HTTPS), and HTTP request.

    Args:
        target: The hostname to check.
        tcp_port: Optional TCP port to test connectivity.
        http_url: Optional HTTP(S) URL to test.
        timeout: Timeout for each individual step in seconds.
        family_hint: Optional address family preference (4 or 6).

    Returns:
        A CheckReport containing the results of all steps.

    Raises:
        ValueError: If timeout is not greater than 0.
    """
    validate_timeout(timeout)
    logger.debug("Running check for %s (tcp_port=%s, http_url=%s)", target, tcp_port, http_url)

    steps: List[CheckStep] = []
    resolved: List[str] = []

    try:
        addresses = await _resolve(target, timeout, family_hint)
        resolved.extend(addresses)
        logger.debug("DNS resolved %s to %s", target, addresses)
        steps.append(CheckStep("dns", "ok", ", ".join(addresses), 0.0))
    except Exception as exc:  # pylint: disable=broad-except
        logger.warning("DNS resolution failed for %s: %s", target, exc)
        steps.append(CheckStep("dns", "error", str(exc), None))
        return CheckReport(target=target, steps=steps, resolved=resolved)

    if tcp_port:
        for address in resolved:
            try:
                latency = await _tcp_connect(address, tcp_port, timeout)
                logger.debug("TCP connect to %s:%d succeeded (%.1fms)", address, tcp_port, latency)
                steps.append(CheckStep(f"tcp:{tcp_port}", "ok", address, latency))
                break
            except Exception as exc:  # pylint: disable=broad-except
                logger.warning("TCP connect to %s:%d failed: %s", address, tcp_port, exc)
                steps.append(CheckStep(f"tcp:{tcp_port}", "error", str(exc), None))
        else:
            return CheckReport(target=target, steps=steps, resolved=resolved)

    if http_url:
        parsed = urlparse(http_url)
        host = parsed.hostname or target
        if parsed.scheme == "https":
            try:
                tls_latency = await _tls_handshake(host, parsed.port or 443, timeout)
                logger.debug("TLS handshake with %s succeeded (%.1fms)", host, tls_latency)
                steps.append(CheckStep("tls", "ok", host, tls_latency))
            except Exception as exc:  # pylint: disable=broad-except
                logger.warning("TLS handshake with %s failed: %s", host, exc)
                steps.append(CheckStep("tls", "error", str(exc), None))
                return CheckReport(target=target, steps=steps, resolved=resolved)

        try:
            http_latency = await _http_head(http_url, timeout)
            logger.debug("HTTP request to %s succeeded (%.1fms)", http_url, http_latency)
            steps.append(CheckStep("http", "ok", http_url, http_latency))
        except Exception as exc:  # pylint: disable=broad-except
            logger.warning("HTTP request to %s failed: %s", http_url, exc)
            steps.append(CheckStep("http", "error", str(exc), None))

    return CheckReport(target=target, steps=steps, resolved=resolved)
