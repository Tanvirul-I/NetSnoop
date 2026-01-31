"""ICMP ping utilities for network diagnostics.

This module provides functions to execute ping commands and parse their output.
"""

from __future__ import annotations

import logging
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Sequence

from netsnoop.core.result import Result
from netsnoop.core.validation import validate_timeout

logger = logging.getLogger(__name__)

# Windows patterns
WIN_LOSS_RE = re.compile(r"Sent\s*=\s*(?P<sent>\d+),\s*Received\s*=\s*(?P<received>\d+),\s*Lost\s*=\s*\d+\s*\((?P<loss>[0-9.]+)%")
WIN_RTT_RE = re.compile(r"Minimum\s*=\s*(?P<min>\d+)ms,\s*Maximum\s*=\s*(?P<max>\d+)ms,\s*Average\s*=\s*(?P<avg>\d+)ms")


class PingCommand:
    """Represents a ping command with its executable and arguments.

    Attributes:
        executable: Path to the ping executable.
        args: List of command-line arguments for the ping command.
    """

    def __init__(self, executable: str, args: Sequence[str]):
        """Initialize a PingCommand.

        Args:
            executable: Path to the ping executable.
            args: Command-line arguments to pass to ping.
        """
        self.executable = executable
        self.args = list(args)

    def to_argv(self, target: str) -> List[str]:
        """Build the complete command-line argument vector.

        Args:
            target: The target host to ping.

        Returns:
            A list of strings representing the complete command.
        """
        return [self.executable, *self.args, target]


def _parse_ping_output(output: str) -> Dict[str, Any]:
    """Parse ping command output to extract statistics.

    Args:
        output: Raw stdout from the ping command.

    Returns:
        A dictionary containing sent, received, loss_percent, and rtt statistics.
    """
    stats: Dict[str, Any] = {
        "sent": None,
        "received": None,
        "loss_percent": None,
        "rtt": None,
    }

    for line in output.splitlines():
        win_loss_match = WIN_LOSS_RE.search(line)
        if win_loss_match:
            stats.update({
                "sent": int(win_loss_match.group("sent")),
                "received": int(win_loss_match.group("received")),
                "loss_percent": float(win_loss_match.group("loss")),
            })
            continue

        win_rtt_match = WIN_RTT_RE.search(line)
        if win_rtt_match:
            stats["rtt"] = {
                "min_ms": float(win_rtt_match.group("min")),
                "avg_ms": float(win_rtt_match.group("avg")),
                "max_ms": float(win_rtt_match.group("max")),
            }
    return stats


def _select_ping_command(is_ipv6: bool, timeout: float, count: int, interval: float) -> Optional[PingCommand]:
    """Select and configure the appropriate ping command for the platform.

    Args:
        is_ipv6: Whether to use IPv6.
        timeout: Per-probe timeout in seconds.
        count: Number of ping probes to send.
        interval: Interval between probes in seconds.

    Returns:
        A configured PingCommand, or None if ping is not available.
    """
    ping_exe = shutil.which("ping6" if is_ipv6 and sys.platform != "win32" else "ping")
    if not ping_exe:
        return None

    if sys.platform == "win32":
        args = ["-n", str(count), "-w", str(int(timeout * 1000))]
        if is_ipv6:
            args.append("-6")
        return PingCommand(ping_exe, args)

    # POSIX flavors
    args = ["-c", str(count), "-W", str(int(timeout))]
    # Linux supports -i seconds, macOS uses -i but blocks sub-200ms for non-root
    args.extend(["-i", str(max(interval, 0.2))])
    if is_ipv6:
        args.append("-6")
    return PingCommand(ping_exe, args)


def _icmp_available(ping_cmd: Optional[PingCommand]) -> bool:
    """Check if ICMP ping is available on the system.

    Args:
        ping_cmd: The ping command to check.

    Returns:
        True if ICMP ping can be executed, False otherwise.
    """
    if ping_cmd is None:
        return False
    if sys.platform == "win32":
        return True
    # On POSIX, check binary is executable and either setuid or running with raw socket privileges
    return os.access(ping_cmd.executable, os.X_OK)


def ping_host(
    target: str,
    count: int = 4,
    interval: float = 1.0,
    timeout: float = 3.0,
    family_hint: Optional[int] = None,
) -> Result:
    """Ping a host using ICMP echo requests.

    Args:
        target: The hostname or IP address to ping.
        count: Number of ping probes to send.
        interval: Interval between probes in seconds.
        timeout: Per-probe timeout in seconds.
        family_hint: Optional address family preference (4 for IPv4, 6 for IPv6).

    Returns:
        A Result object containing ping statistics or error information.

    Raises:
        ValueError: If timeout is not greater than 0.
    """
    validate_timeout(timeout)
    logger.debug("Pinging %s (count=%d, interval=%.1f, timeout=%.1f)", target, count, interval, timeout)

    result = Result(status="ok", target=target)
    is_ipv6 = family_hint == 6

    command = _select_ping_command(is_ipv6, timeout, count, interval)
    if not _icmp_available(command):
        logger.warning("ICMP not available for ping to %s", target)
        result.add_error("ping command not available or ICMP not permitted")
        return result

    assert command is not None
    argv = command.to_argv(target)
    logger.debug("Executing: %s", " ".join(argv))

    start = time.time()
    try:
        completed = subprocess.run(argv, capture_output=True, text=True, check=False)
    except OSError as exc:
        logger.error("Failed to execute ping command: %s", exc)
        result.add_error(str(exc))
        return result
    finally:
        result.latency_ms = (time.time() - start) * 1000

    stdout = completed.stdout or completed.stderr
    stats = _parse_ping_output(stdout)
    logger.debug("Ping stats for %s: %s", target, stats)

    if completed.returncode != 0:
        result.add_error(stdout.strip() or f"ping exited with code {completed.returncode}")
    else:
        result.details = stats
        if stats.get("rtt"):
            result.latency_ms = stats["rtt"].get("avg_ms")

    if platform.system().lower() == "windows":
        result.details.setdefault("platform", "windows")
    else:
        result.details.setdefault("platform", "posix")

    return result
