# Troubleshooting

## ICMP / ping permissions
- Windows: built-in `ping` works without elevation.
- Linux/macOS: raw ICMP requires setuid `ping` or CAP_NET_RAW. NetSnoop reports `ping command not available or ICMP not permitted` when the binary is missing or permissions are insufficient.

## IPv6 targets
- Use `--ipv6` for ping/scan/trace to force v6.
- For TLS endpoints wrap IPv6 literals in brackets: `netsnoop tls "[2001:db8::1]:443"`.
- HTTP `--connect` hosts may be bracketed; NetSnoop normalizes them before connecting.

## Local-only tests
- All automated tests spin up loopback HTTP/TCP servers to avoid external network reliance.
- If ephemeral ports are exhausted, reduce `--concurrency` or retry after a pause.
