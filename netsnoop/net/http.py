"""HTTP inspection utilities for network diagnostics.

This module provides HTTP request inspection with redirect following
and detailed hop-by-hop response analysis.
"""

from __future__ import annotations

import http.client
import logging
import socket
import ssl
import time
from dataclasses import dataclass
from typing import Dict, List, Optional
from urllib.parse import urljoin, urlparse

from netsnoop.core.validation import validate_timeout

logger = logging.getLogger(__name__)


@dataclass
class HttpHop:
    """Represents a single HTTP request/response in a redirect chain.

    Attributes:
        url: The URL that was requested.
        status: HTTP status code, if available.
        reason: HTTP reason phrase (e.g., "OK", "Not Found").
        elapsed_ms: Time taken for this request in milliseconds.
        headers: Response headers as a dictionary.
        content_length: Content-Length header value, if present.
        content_type: Content-Type header value, if present.
    """

    url: str
    status: Optional[int]
    reason: str
    elapsed_ms: Optional[float]
    headers: Dict[str, str]
    content_length: Optional[int]
    content_type: Optional[str]


@dataclass
class HttpReport:
    """Report containing results of an HTTP inspection.

    Attributes:
        target: The original URL that was inspected.
        method: The HTTP method used (HEAD or GET).
        hops: List of HttpHop objects for each request in the redirect chain.
        total_elapsed_ms: Total time for all requests in milliseconds.
        error: Error message if the inspection failed, None otherwise.
    """

    target: str
    method: str
    hops: List[HttpHop]
    total_elapsed_ms: Optional[float]
    error: Optional[str] = None


_REDIRECT_STATUSES = {301, 302, 303, 307, 308}


def _parse_int(value: Optional[str]) -> Optional[int]:
    """Parse an optional string to an integer.

    Args:
        value: String to parse, or None.

    Returns:
        The parsed integer, or None if parsing fails.
    """
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _build_headers(host_override: Optional[str], user_agent: Optional[str]) -> Dict[str, str]:
    """Build HTTP request headers.

    Args:
        host_override: Optional Host header value to override.
        user_agent: Optional User-Agent header value.

    Returns:
        A dictionary of HTTP headers.
    """
    headers: Dict[str, str] = {"Connection": "close"}
    if user_agent:
        headers["User-Agent"] = user_agent
    if host_override:
        headers["Host"] = host_override
    return headers


def _normalize_host(host: Optional[str]) -> Optional[str]:
    """Normalize a hostname by removing IPv6 brackets.

    Args:
        host: The hostname to normalize.

    Returns:
        The normalized hostname.
    """
    if not host:
        return host
    if host.startswith("[") and host.endswith("]"):
        return host[1:-1]
    return host


def _request_once(
    url: str,
    method: str,
    timeout: float,
    headers: Dict[str, str],
    connect_to: Optional[str] = None,
) -> HttpHop:
    """Make a single HTTP request.

    Args:
        url: The URL to request.
        method: HTTP method (HEAD or GET).
        timeout: Request timeout in seconds.
        headers: HTTP headers to send.
        connect_to: Optional IP/hostname to connect to instead of the URL host.
            This is useful for front-door testing where you want to test
            a specific server while using a different Host header.

    Returns:
        An HttpHop object with the request results.

    Note:
        When connect_to is specified for HTTPS, TLS certificate verification
        is disabled (check_hostname=False, verify_mode=CERT_NONE) because the
        certificate will be issued for the original hostname, not the IP/host
        we're connecting to. This is intentional for diagnostic purposes.
    """
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError(f"Invalid URL: {url}")

    is_https = parsed.scheme.lower() == "https"
    port = parsed.port
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    # Allow connecting to a different host than the URL specifies (for front-door testing)
    target_host = _normalize_host(connect_to) if connect_to else parsed.hostname
    if target_host is None:
        raise ValueError(f"Invalid URL: {url}")

    start = time.time()
    logger.debug("HTTP %s %s (connect=%s) starting", method, url, target_host)

    connection: http.client.HTTPConnection

    if is_https:
        if connect_to:
            # When using connect_to with HTTPS, we disable TLS verification because
            # we're connecting to a different address than what the certificate expects.
            # This is intentional for front-door/load-balancer testing scenarios where
            # you want to test a specific backend server using its IP address while
            # sending the correct Host header for the application.
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            connection = http.client.HTTPSConnection(
                target_host, port, timeout=timeout, context=context
            )
        else:
            connection = http.client.HTTPSConnection(target_host, port, timeout=timeout)
    else:
        connection = http.client.HTTPConnection(target_host, port, timeout=timeout)

    try:
        connection.request(method, path, headers=headers)
        response = connection.getresponse()
        response.read()  # Drain body so the connection can close cleanly.
    finally:
        connection.close()

    elapsed_ms = (time.time() - start) * 1000

    response_headers = {key: value for key, value in response.getheaders()}
    logger.debug("HTTP %s %s -> %s", method, url, response.status)
    return HttpHop(
        url=url,
        status=response.status,
        reason=response.reason or "",
        elapsed_ms=elapsed_ms,
        headers=response_headers,
        content_length=_parse_int(response_headers.get("Content-Length")),
        content_type=response_headers.get("Content-Type"),
    )


def http_inspect(
    url: str,
    method: str = "HEAD",
    timeout: float = 5.0,
    host_header: Optional[str] = None,
    user_agent: Optional[str] = "netsnoop",
    max_redirects: int = 5,
    connect_to: Optional[str] = None,
) -> HttpReport:
    """Inspect an HTTP endpoint by following redirects and collecting response data.

    Performs HTTP requests following any redirects up to max_redirects, collecting
    detailed information about each hop in the redirect chain.

    Args:
        url: The URL to inspect.
        method: HTTP method to use ("HEAD" or "GET").
        timeout: Request timeout in seconds.
        host_header: Optional Host header override.
        user_agent: User-Agent header value.
        max_redirects: Maximum number of redirects to follow.
        connect_to: Optional IP/hostname to connect to for front-door testing.

    Returns:
        An HttpReport containing all hops and any errors.

    Raises:
        ValueError: If method is not HEAD or GET, or if timeout is not greater than 0.
    """
    validate_timeout(timeout)
    normalized_method = method.upper()
    if normalized_method not in {"HEAD", "GET"}:
        raise ValueError("Only HEAD and GET methods are supported")

    logger.debug("HTTP inspect: %s %s (timeout=%.1f, max_redirects=%d)", normalized_method, url, timeout, max_redirects)

    hops: List[HttpHop] = []
    current_url = url
    headers = _build_headers(host_header, user_agent)
    start = time.time()
    visited: set[str] = set()

    try:
        for _redirect_count in range(max_redirects + 1):
            if current_url in visited:
                logger.warning("Redirect loop detected at %s", current_url)
                return HttpReport(
                    target=url,
                    method=normalized_method,
                    hops=hops,
                    total_elapsed_ms=(time.time() - start) * 1000,
                    error="redirect loop detected",
                )

            visited.add(current_url)
            try:
                hop = _request_once(current_url, normalized_method, timeout, headers, connect_to)
            except (TimeoutError, socket.timeout):
                logger.error("HTTP request to %s timed out", current_url)
                return HttpReport(
                    target=url,
                    method=normalized_method,
                    hops=hops,
                    total_elapsed_ms=(time.time() - start) * 1000,
                    error="request timed out",
                )
            except Exception as exc:  # pylint: disable=broad-except
                logger.exception("HTTP inspection failed: %s", exc)
                return HttpReport(
                    target=url,
                    method=normalized_method,
                    hops=hops,
                    total_elapsed_ms=(time.time() - start) * 1000,
                    error=str(exc),
                )
            hops.append(hop)

            if hop.status not in _REDIRECT_STATUSES:
                break

            location = hop.headers.get("Location")
            if not location:
                break

            next_url = urljoin(current_url, location)
            logger.info("Redirected to %s", next_url)
            current_url = next_url
            if hop.status == 303:
                normalized_method = "GET"
        else:
            return HttpReport(
                target=url,
                method=normalized_method,
                hops=hops,
                total_elapsed_ms=(time.time() - start) * 1000,
                error="redirect limit exceeded",
            )

    except Exception as exc:  # pylint: disable=broad-except
        logger.exception("HTTP inspection failed: %s", exc)
        return HttpReport(
            target=url,
            method=normalized_method,
            hops=hops,
            total_elapsed_ms=(time.time() - start) * 1000,
            error=str(exc),
        )

    total_elapsed_ms = (time.time() - start) * 1000
    logger.debug("HTTP inspect completed: %d hops, %.1fms total", len(hops), total_elapsed_ms)
    return HttpReport(
        target=url,
        method=normalized_method,
        hops=hops,
        total_elapsed_ms=total_elapsed_ms,
        error=None,
    )
