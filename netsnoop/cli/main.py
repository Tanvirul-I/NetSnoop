from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
import time
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Dict, List, Optional

from netsnoop import __version__
from netsnoop.core.async_utils import run_async
from netsnoop.core.config import CommandConfig
from netsnoop.net.check import run_check
from netsnoop.net.dns import resolve_host
from netsnoop.net.http import http_inspect
from netsnoop.net.ping import ping_host
from netsnoop.net.scan import ScanReport, parse_ports, scan_ports
from netsnoop.net.tls import tls_inspect
from netsnoop.net.trace import traceroute

if TYPE_CHECKING:
    from netsnoop.core.result import Result

logger = logging.getLogger("netsnoop")
ResultBundle = tuple[List[dict], List[str], List[str]]


def _configure_logging(verbose: bool, quiet: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    if quiet:
        level = logging.ERROR

    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] [%(name)s] %(message)s",
    )
    logging.getLogger("asyncio").setLevel(level)


def _serialize_args(args: argparse.Namespace) -> Dict[str, object]:
    serialized: Dict[str, object] = {}
    for key, value in vars(args).items():
        if key.startswith("_"):
            continue
        if isinstance(value, (str, int, float, bool, list, tuple, type(None))):
            serialized[key] = value
    return serialized


def _build_report(
    command: str,
    args: argparse.Namespace,
    started_at: datetime,
    duration_ms: float,
    results: List[dict],
    errors: List[str],
    exit_code: int,
) -> Dict[str, object]:
    return {
        "schema_version": "1.1",
        "command": command,
        "args": _serialize_args(args),
        "started_at": started_at.isoformat(),
        "duration_ms": duration_ms,
        "results": results,
        "errors": errors,
        "exit_code": exit_code,
    }


def _build_command_config(
    timeout: float,
    count: int,
    interval: float,
    resolve: bool,
    json_output: bool,
    ipv4: bool,
    ipv6: bool,
) -> CommandConfig:
    family: Optional[int] = None
    if ipv4 and not ipv6:
        family = 4
    elif ipv6 and not ipv4:
        family = 6

    return CommandConfig(
        timeout=timeout,
        count=count,
        interval=interval,
        resolve=resolve,
        json_output=json_output,
        family=family,
    )


def _echo_result(result: Result) -> List[str]:
    lines: List[str] = []
    if result.status == "error":
        lines.append(f"[error] {result.errors[-1] if result.errors else 'unknown error'}")
        return lines

    latency = f"{result.latency_ms:.2f}" if result.latency_ms is not None else "n/a"
    lines.append(f"[ok] target={result.target} latency_ms={latency}")
    for key, value in result.details.items():
        lines.append(f"  {key}: {value}")
    return lines


def _add_common_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("host", help="Target host")
    parser.add_argument("--timeout", type=float, default=3.0, help="Timeout in seconds")
    parser.add_argument("--count", "-c", type=int, default=4, help="Number of probes/packets")
    parser.add_argument("--interval", "-i", type=float, default=1.0, help="Interval between probes")
    parser.add_argument("--resolve", dest="resolve", action="store_true", default=True, help="Resolve hostnames")
    parser.add_argument("--no-resolve", dest="resolve", action="store_false", help="Disable hostname resolution")
    parser.add_argument("--json", "-j", action="store_true", help="Output JSON")
    parser.add_argument("--ipv4", action="store_true", help="Use IPv4")
    parser.add_argument("--ipv6", action="store_true", help="Use IPv6")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="NetSnoop: lightweight networking diagnostics.")
    parser.add_argument("--version", action="version", version=f"netsnoop {__version__}")
    parser.add_argument("--verbose", action="store_true", help="Enable verbose logging")
    parser.add_argument("--quiet", action="store_true", help="Suppress non-essential output")
    subparsers = parser.add_subparsers(dest="command", required=True)

    dns_parser = subparsers.add_parser("dns", help="Resolve DNS A/AAAA records")
    _add_common_options(dns_parser)

    ping_parser = subparsers.add_parser("ping", help="Send ICMP echo requests")
    _add_common_options(ping_parser)

    trace_parser = subparsers.add_parser("trace", help="Run a UDP traceroute")
    _add_common_options(trace_parser)

    scan_parser = subparsers.add_parser("scan", help="Async TCP port scanner")
    scan_parser.add_argument("host", help="Target host")
    scan_parser.add_argument("--ports", default="1-1024", help="Port list or range (e.g. 22,80,443 or 1-1024)")
    scan_parser.add_argument("--concurrency", type=int, default=100, help="Maximum concurrent connections")
    scan_parser.add_argument("--timeout", type=float, default=1.0, help="Per-connection timeout")
    scan_parser.add_argument("--banner", action="store_true", help="Attempt to read service banners")
    scan_parser.add_argument("--json", "-j", action="store_true", help="Output JSON")
    scan_parser.add_argument("--ipv4", action="store_true", help="Use IPv4")
    scan_parser.add_argument("--ipv6", action="store_true", help="Use IPv6")

    check_parser = subparsers.add_parser("check", help="Connectivity pipeline")
    check_parser.add_argument("host", help="Target host")
    check_parser.add_argument("--tcp", type=int, help="TCP port to validate")
    check_parser.add_argument("--http", help="Optional HTTP/HTTPS URL for HEAD")
    check_parser.add_argument("--timeout", type=float, default=3.0, help="Step timeout seconds")
    check_parser.add_argument("--json", "-j", action="store_true", help="Output JSON")
    check_parser.add_argument("--ipv4", action="store_true", help="Use IPv4")
    check_parser.add_argument("--ipv6", action="store_true", help="Use IPv6")

    http_parser = subparsers.add_parser("http", help="Inspect HTTP(S) responses")
    http_parser.add_argument("url", help="Target URL")
    http_parser.add_argument("--method", choices=["HEAD", "GET"], default="HEAD", help="HTTP method")
    http_parser.add_argument("--timeout", type=float, default=5.0, help="Request timeout seconds")
    http_parser.add_argument("--host", dest="host_header", help="Override Host header")
    http_parser.add_argument("--user-agent", dest="user_agent", help="Custom User-Agent header")
    http_parser.add_argument("--redirects", type=int, default=5, help="Maximum redirects to follow")
    http_parser.add_argument("--connect", dest="connect_to", help="Connect to this address instead of URL host (for front-door testing)")
    http_parser.add_argument("--json", "-j", action="store_true", help="Output JSON")

    tls_parser = subparsers.add_parser("tls", help="Inspect TLS handshake and certificates")
    tls_parser.add_argument("endpoint", help="Target in host:port format")
    tls_parser.add_argument("--timeout", type=float, default=5.0, help="Handshake timeout seconds")
    tls_parser.add_argument("--server-name", help="SNI server name override")
    tls_parser.add_argument("--json", "-j", action="store_true", help="Output JSON")

    return parser


async def _run_dns(args: argparse.Namespace) -> ResultBundle:
    config = _build_command_config(args.timeout, 1, 0.0, True, args.json, args.ipv4, args.ipv6)
    result = await asyncio.to_thread(resolve_host, args.host, config.timeout, config.family)
    errors: List[str] = result.errors if result.status == "error" else []
    return [result.to_dict()], _echo_result(result), errors


async def _run_ping(args: argparse.Namespace) -> ResultBundle:
    config = _build_command_config(args.timeout, args.count, args.interval, True, args.json, args.ipv4, args.ipv6)
    result = await asyncio.to_thread(
        ping_host,
        args.host,
        config.count,
        config.interval,
        config.timeout,
        config.family,
    )
    errors: List[str] = result.errors if result.status == "error" else []
    return [result.to_dict()], _echo_result(result), errors


async def _run_trace(args: argparse.Namespace) -> ResultBundle:
    config = _build_command_config(args.timeout, args.count, args.interval, args.resolve, args.json, args.ipv4, args.ipv6)
    result = await asyncio.to_thread(
        traceroute,
        args.host,
        config.count,
        config.timeout,
        config.resolve,
        config.family,
    )
    errors: List[str] = result.errors if result.status == "error" else []
    return [result.to_dict()], _echo_result(result), errors


def _family_from_args(args: argparse.Namespace) -> Optional[int]:
    if args.ipv4 and not args.ipv6:
        return 4
    if args.ipv6 and not args.ipv4:
        return 6
    return None


def _scan_to_dict(report: ScanReport) -> Dict[str, object]:
    return {
        "target": report.target,
        "resolved": report.resolved,
        "elapsed_ms": report.elapsed_ms,
        "findings": [
            {
                "address": finding.address,
                "port": finding.port,
                "status": finding.status,
                "latency_ms": finding.latency_ms,
                "banner": finding.banner,
                "error": finding.error,
            }
            for finding in report.findings
        ],
    }


async def _run_scan(args: argparse.Namespace) -> ResultBundle:
    family = _family_from_args(args)
    ports = parse_ports(args.ports)
    report = await scan_ports(
        target=args.host,
        ports=ports,
        timeout=args.timeout,
        concurrency=args.concurrency,
        banner=args.banner,
        family_hint=family,
    )

    if args.json:
        return [_scan_to_dict(report)], [], []

    lines: List[str] = []
    lines.append(f"Target: {report.target} ({', '.join(report.resolved)})")
    lines.append(f"Scanned {len(report.findings)} sockets in {report.elapsed_ms:.1f}ms")
    open_ports = report.open_ports()
    if not open_ports:
        lines.append("No open ports found.")
        return [_scan_to_dict(report)], lines, []

    lines.append("Open ports:")
    for finding in sorted(open_ports, key=lambda f: f.port):
        banner_suffix = f" [{finding.banner}]" if finding.banner else ""
        latency = f"{finding.latency_ms:.1f}ms" if finding.latency_ms is not None else "n/a"
        lines.append(f"  {finding.address}:{finding.port} ({latency}){banner_suffix}")
    return [_scan_to_dict(report)], lines, []


async def _run_check(args: argparse.Namespace) -> ResultBundle:
    family = _family_from_args(args)
    report = await run_check(
        target=args.host,
        tcp_port=args.tcp,
        http_url=args.http,
        timeout=args.timeout,
        family_hint=family,
    )

    if args.json:
        errors = [f"{step.name}: {step.detail}" for step in report.steps if step.status == "error"]
        return [report.to_dict()], [], errors

    lines: List[str] = []
    lines.append(f"Target: {report.target}")
    if report.resolved:
        lines.append("Resolved: " + ", ".join(report.resolved))
    errors = []
    for step in report.steps:
        latency = f"{step.latency_ms:.1f}ms" if step.latency_ms is not None else "n/a"
        lines.append(f"[{step.status}] {step.name}: {step.detail} ({latency})")
        if step.status == "error":
            errors.append(f"{step.name}: {step.detail}")
    return [report.to_dict()], lines, errors


async def _run_http(args: argparse.Namespace) -> ResultBundle:
    report = await asyncio.to_thread(
        http_inspect,
        args.url,
        args.method,
        args.timeout,
        args.host_header,
        args.user_agent or "netsnoop",
        args.redirects,
        getattr(args, 'connect_to', None),
    )

    hops_payload = [
        {
            "url": hop.url,
            "status": hop.status,
            "reason": hop.reason,
            "elapsed_ms": hop.elapsed_ms,
            "headers": hop.headers,
            "content_length": hop.content_length,
            "content_type": hop.content_type,
            "server": hop.headers.get("Server"),
            "cache_control": hop.headers.get("Cache-Control"),
        }
        for hop in report.hops
    ]
    results = [
        {
            "target": report.target,
            "method": report.method,
            "total_elapsed_ms": report.total_elapsed_ms,
            "hops": hops_payload,
            "error": report.error,
        }
    ]

    errors: List[str] = []
    if report.error:
        errors.append(report.error)
    if report.hops and report.hops[-1].status and report.hops[-1].status >= 400:
        errors.append(f"HTTP status {report.hops[-1].status}")

    if args.json:
        return results, [], errors

    lines: List[str] = []
    lines.append(f"HTTP {report.method} {report.target}")
    for idx, hop in enumerate(report.hops, start=1):
        latency = f"{hop.elapsed_ms:.1f}ms" if hop.elapsed_ms is not None else "n/a"
        lines.append(f"[{idx}] {hop.url} -> {hop.status} {hop.reason} ({latency})")
        server = hop.headers.get("Server")
        cache = hop.headers.get("Cache-Control")
        content = hop.content_type or hop.headers.get("Content-Type")
        length = hop.content_length
        if server:
            lines.append(f"    server: {server}")
        if cache:
            lines.append(f"    cache: {cache}")
        if content:
            lines.append(f"    content-type: {content}")
        if length is not None:
            lines.append(f"    content-length: {length}")

    if report.error:
        lines.append(f"error: {report.error}")

    return results, lines, errors


async def _run_tls(args: argparse.Namespace) -> ResultBundle:
    report = await asyncio.to_thread(
        tls_inspect,
        args.endpoint,
        args.timeout,
        args.server_name,
    )

    certificate: Optional[Dict[str, object]] = None
    if report.certificate:
        certificate = {
            "subject": report.certificate.subject,
            "issuer": report.certificate.issuer,
            "subject_alt_names": report.certificate.subject_alt_names,
            "not_before": report.certificate.not_before,
            "not_after": report.certificate.not_after,
            "is_self_signed": report.certificate.is_self_signed,
        }

    result_payload = {
        "target": report.target,
        "server_name": report.server_name,
        "handshake_ms": report.handshake_ms,
        "tls_version": report.tls_version,
        "cipher": report.cipher,
        "certificate": certificate,
        "warnings": report.warnings,
        "errors": report.errors,
    }

    errors = list(report.errors)
    if args.json:
        return [result_payload], [], errors

    lines: List[str] = []
    latency = f"{report.handshake_ms:.1f}ms" if report.handshake_ms is not None else "n/a"
    lines.append(f"TLS {report.server_name} ({latency})")
    if report.tls_version:
        lines.append(f"  version: {report.tls_version}")
    if report.cipher:
        name, protocol, bits = report.cipher
        lines.append(f"  cipher: {name} ({protocol}, {bits} bits)")
    if certificate:
        subject = certificate.get("subject", {})
        cn = subject.get("commonName") if isinstance(subject, dict) else None
        if cn:
            lines.append(f"  subject: {cn}")
        issuer = certificate.get("issuer", {})
        issuer_cn = issuer.get("commonName") if isinstance(issuer, dict) else None
        if issuer_cn:
            lines.append(f"  issuer: {issuer_cn}")
        not_after = certificate.get("not_after")
        if isinstance(not_after, str) and not_after:
            lines.append(f"  not_after: {not_after}")
    for warn in report.warnings:
        lines.append(f"  warning: {warn}")
    for err in report.errors:
        lines.append(f"  error: {err}")

    return [result_payload], lines, errors


def main(argv: Optional[list[str]] = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)

    _configure_logging(args.verbose, args.quiet)
    started_at = datetime.now(timezone.utc)
    start_time = time.time()

    async def _dispatch() -> ResultBundle:
        if args.command == "dns":
            return await _run_dns(args)
        if args.command == "ping":
            return await _run_ping(args)
        if args.command == "trace":
            return await _run_trace(args)
        if args.command == "scan":
            return await _run_scan(args)
        if args.command == "check":
            return await _run_check(args)
        if args.command == "http":
            return await _run_http(args)
        if args.command == "tls":
            return await _run_tls(args)
        return [], [], ["unknown command"]

    exit_code = 0
    lines: List[str] = []
    errors: List[str] = []
    results: List[dict] = []

    try:
        dispatch_result = run_async(_dispatch())
        if dispatch_result is not None:
            results, lines, errors = dispatch_result
    except Exception as exc:  # pylint: disable=broad-except
        logger.exception("Command execution failed: %s", exc)
        errors = [str(exc)]
        exit_code = 3

    duration_ms = (time.time() - start_time) * 1000
    if exit_code == 0:
        exit_code = 0 if not errors else 1

    report = _build_report(
        args.command,
        args,
        started_at,
        duration_ms,
        results,
        errors,
        exit_code,
    )

    if args.json:
        print(json.dumps(report, indent=2))
    elif not args.quiet:
        for line in lines:
            print(line)
        if errors:
            print("; ".join(errors), file=sys.stderr)
    elif errors:
        print("; ".join(errors), file=sys.stderr)

    sys.exit(exit_code)


if __name__ == "__main__":
    main()
