from __future__ import annotations

import argparse
import asyncio
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from netsnoop.net.scan import parse_ports, scan_ports


async def _run_trial(host: str, ports: str, concurrency: int, timeout: float) -> float:
    parsed_ports = parse_ports(ports)
    start = time.time()
    await scan_ports(host, parsed_ports, timeout=timeout, concurrency=concurrency)
    return (time.time() - start) * 1000


async def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark sequential vs concurrent scanning")
    parser.add_argument("host", help="Target host", nargs="?", default="127.0.0.1")
    parser.add_argument("--ports", default="20-40", help="Port range to test")
    parser.add_argument("--timeout", type=float, default=0.5, help="Timeout per connection")
    parser.add_argument("--concurrency", type=int, default=100, help="High-water concurrency for comparison")
    args = parser.parse_args()

    sequential = await _run_trial(args.host, args.ports, concurrency=1, timeout=args.timeout)
    concurrent = await _run_trial(
        args.host,
        args.ports,
        concurrency=args.concurrency,
        timeout=args.timeout,
    )

    print("Benchmark results (ms):")
    print(f"  Sequential (1 worker): {sequential:.1f}")
    print(f"  Concurrent ({args.concurrency} workers): {concurrent:.1f}")
    speedup = sequential / concurrent if concurrent else 0
    print(f"  Speedup: {speedup:.2f}x")


if __name__ == "__main__":
    asyncio.run(main())
