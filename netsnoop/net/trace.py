"""Traceroute utilities for network diagnostics.

This module provides traceroute functionality for tracing the path to a target host.
"""

from __future__ import annotations

import logging
import shutil
import subprocess
import time
from typing import Dict, List, Optional

from netsnoop.core.result import Result
from netsnoop.core.validation import validate_timeout

logger = logging.getLogger(__name__)


def traceroute(
    target: str,
    count: int = 3,
    timeout: float = 3.0,
    resolve: bool = True,
    family_hint: Optional[int] = None,
    max_hops: int = 30,
) -> Result:
    """Trace the route to a target host.

    Uses the system's tracert command (Windows) to discover the network path
    to the target, showing each hop along the way.

    Args:
        target: The hostname or IP address to trace.
        count: Number of probes per hop (not used on Windows tracert).
        timeout: Per-hop timeout in seconds.
        resolve: Whether to resolve IP addresses to hostnames.
        family_hint: Optional address family preference (4 for IPv4, 6 for IPv6).
        max_hops: Maximum number of hops to trace.

    Returns:
        A Result object containing hop information or error details.

    Raises:
        ValueError: If timeout is not greater than 0.
    """
    validate_timeout(timeout)
    logger.debug(
        "Traceroute to %s (max_hops=%d, timeout=%.1f, resolve=%s)",
        target, max_hops, timeout, resolve
    )

    result = Result(status="ok", target=target)

    trace_cmd = shutil.which("tracert")
    if not trace_cmd:
        logger.error("tracert command not found")
        result.add_error("tracert command not available")
        return result

    # Windows tracert: -h max_hops, -w timeout_ms, -d disable name resolution
    args: List[str] = [trace_cmd, "-h", str(max_hops), "-w", str(int(timeout * 1000))]
    if not resolve:
        args.append("-d")
    if family_hint == 4:
        args.append("-4")
    elif family_hint == 6:
        args.append("-6")
    args.append(target)

    logger.debug("Executing: %s", " ".join(args))

    start = time.time()
    try:
        completed = subprocess.run(args, capture_output=True, text=True, check=False)
    except OSError as exc:
        logger.error("Failed to execute tracert: %s", exc)
        result.add_error(str(exc))
        return result
    finally:
        result.latency_ms = (time.time() - start) * 1000

    stdout = completed.stdout or completed.stderr
    if completed.returncode != 0:
        result.add_error(stdout.strip() or f"tracert exited with code {completed.returncode}")
        return result

    hops: List[Dict[str, str]] = []
    for line in stdout.splitlines():
        if not line.strip() or line.lower().startswith("tracing"):
            continue
        # Skip header lines
        if "over a maximum" in line.lower() or "hops" in line.lower():
            continue

        parts = line.split()
        try:
            hop_no = int(parts[0])
        except (ValueError, IndexError):
            continue

        address = None
        latencies: List[str] = []

        # Windows format: "  1    <1 ms    <1 ms    <1 ms  192.168.1.1"
        i = 1
        while i < len(parts):
            token = parts[i]
            if token == "ms" and latencies:
                # The previous item was a latency value, append "ms" to it
                latencies[-1] = f"{latencies[-1]}ms"
            elif token == "*":
                latencies.append("*")
            elif token.replace("<", "").replace(".", "").isdigit() or token.startswith("<"):
                # This is a latency value (e.g., "<1", "12")
                latencies.append(token)
            elif token not in ("ms",):
                # This should be the address/hostname
                # Remove brackets if present (Windows uses [addr])
                clean_token = token.strip("[]")
                if address is None:
                    address = clean_token
            i += 1

        hop_info: Dict[str, str] = {"hop": str(hop_no)}
        if address:
            hop_info["address"] = address
        if latencies:
            valid_latencies = [lat for lat in latencies if lat != "*"]
            if valid_latencies:
                hop_info["latency"] = valid_latencies[0]
            else:
                hop_info["latency"] = "*"
        hops.append(hop_info)

    logger.debug("Traceroute to %s found %d hops", target, len(hops))
    result.details = {"hops": hops}
    return result
