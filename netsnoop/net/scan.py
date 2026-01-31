from __future__ import annotations

import asyncio
import contextlib
import socket
import time
from dataclasses import dataclass
from typing import Awaitable, List, Optional, Sequence, Tuple

from netsnoop.core.async_utils import async_timeout, gather_with_concurrency


@dataclass
class PortFinding:
    address: str
    port: int
    status: str
    latency_ms: Optional[float]
    banner: Optional[str] = None
    error: Optional[str] = None


@dataclass
class ScanReport:
    target: str
    resolved: List[str]
    findings: List[PortFinding]
    elapsed_ms: float

    def open_ports(self) -> List[PortFinding]:
        return [finding for finding in self.findings if finding.status == "open"]


def parse_ports(ports: str) -> List[int]:
    selected: List[int] = []
    for chunk in ports.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start_s, end_s = chunk.split("-", 1)
            start, end = int(start_s), int(end_s)
            selected.extend(range(start, end + 1))
        else:
            selected.append(int(chunk))
    return sorted({port for port in selected if 0 < port < 65536})


async def _probe_port(
    address: str,
    port: int,
    family: int,
    timeout: float,
    fetch_banner: bool,
) -> PortFinding:
    start = time.time()
    try:
        reader, writer = await async_timeout(
            asyncio.open_connection(address, port, family=family), timeout
        )
        latency_ms = (time.time() - start) * 1000
        banner: Optional[str] = None
        if fetch_banner:
            with contextlib.suppress(asyncio.TimeoutError):
                banner_bytes = await async_timeout(reader.read(64), 0.5)
                if banner_bytes:
                    banner = banner_bytes.decode(errors="ignore").strip()
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
        return PortFinding(address=address, port=port, status="open", latency_ms=latency_ms, banner=banner)
    except asyncio.TimeoutError:
        return PortFinding(address=address, port=port, status="filtered", latency_ms=None)
    except (ConnectionRefusedError, OSError) as exc:
        return PortFinding(
            address=address,
            port=port,
            status="closed",
            latency_ms=None,
            error=str(exc),
        )


async def _resolve_all(target: str, family_hint: Optional[int]) -> List[Tuple[str, int]]:
    loop = asyncio.get_running_loop()
    family = socket.AF_UNSPEC
    if family_hint == 4:
        family = socket.AF_INET
    elif family_hint == 6:
        family = socket.AF_INET6

    addrinfo = await loop.getaddrinfo(target, None, family=family, type=socket.SOCK_STREAM)
    addresses: List[Tuple[str, int]] = []
    for family, _, _, _, sockaddr in addrinfo:
        ip, *_ = sockaddr
        addresses.append((ip, family))
    return addresses


async def scan_ports(
    target: str,
    ports: Sequence[int],
    timeout: float = 1.0,
    concurrency: int = 100,
    banner: bool = False,
    family_hint: Optional[int] = None,
) -> ScanReport:
    addresses = await _resolve_all(target, family_hint)
    findings: List[PortFinding] = []
    start = time.time()

    tasks: List[Awaitable[PortFinding]] = []
    for address, family in addresses:
        for port in ports:
            tasks.append(
                _probe_port(
                    address=address,
                    port=port,
                    family=family,
                    timeout=timeout,
                    fetch_banner=banner,
                )
            )

    if not tasks:
        raise RuntimeError(f"No addresses found for target {target}")

    results = await gather_with_concurrency(max(1, concurrency), tasks)
    findings.extend(results)
    elapsed_ms = (time.time() - start) * 1000
    resolved = [address for address, _ in addresses]

    return ScanReport(target=target, resolved=resolved, findings=findings, elapsed_ms=elapsed_ms)
