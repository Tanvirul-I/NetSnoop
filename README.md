# NetSnoop

NetSnoop is a lightweight, Python-based CLI for network diagnostics. It consolidates DNS resolution, ICMP ping, traceroute, TCP scanning, TLS inspection, and HTTP reachability checks into a single ergonomic interface with structured output suitable for automation.

## Installation

### Prerequisites
- Python 3.9 or higher

### Install from source

```bash
# Clone the repository
git clone <repo-url>
cd netsnoop

# Create and activate virtual environment
python -m venv .venv

# Windows PowerShell
.venv\Scripts\Activate.ps1

# Windows Command Prompt
.venv\Scripts\activate.bat

# macOS/Linux
source .venv/bin/activate

# Install the package
pip install .
```

After installation the console script is available immediately:

```bash
netsnoop --help
```

## Quick Start

Probe a host with sensible defaults:

```bash
netsnoop ping example.com
netsnoop scan example.com --ports 22,80,443 --timeout 1.0
netsnoop http https://example.com --method GET --json
```

Each subcommand supports `--json` for structured output and `--ipv4`/`--ipv6` to pin address families.

## Usage Examples

### DNS Resolution

```bash
# Resolve a hostname
netsnoop dns example.com

# Resolve IPv4 only
netsnoop dns example.com --ipv4
```

### Ping

```bash
# Basic ping
netsnoop ping example.com

# Custom count and timeout
netsnoop ping example.com --count 10 --timeout 2.0
```

### Port Scanning

```bash
# Scan specific ports
netsnoop scan 10.0.0.5 --ports 22,80,443

# Scan port range with high concurrency
netsnoop scan 10.0.0.5 --ports 1-1024 --concurrency 200 --timeout 0.5

# Include banner grabbing
netsnoop scan 10.0.0.5 --ports 22,80 --banner
```

### TLS Inspection

```bash
# Inspect TLS certificate
netsnoop tls example.com:443

# JSON output for automation
netsnoop tls example.com:443 --json
```

### HTTP Inspection

```bash
# HEAD request
netsnoop http https://example.com

# GET request with JSON output
netsnoop http https://example.com --method GET --json
```

### Connectivity Check

```bash
# Full connectivity check (DNS → TCP → TLS → HTTP)
netsnoop check api.internal --tcp 443 --http https://api.internal/health --timeout 3
```

## Development

### Setting Up Development Environment

```bash
# Install with development dependencies
pip install -e .[dev]
```

### Running Tests

```bash
# Run all tests
pytest

# Run with verbose output
pytest -v

# Run specific test file
pytest tests/test_dns.py
```

### Code Quality Checks

```bash
# Linting with ruff
ruff check netsnoop/ tests/

# Auto-fix lint issues
ruff check --fix netsnoop/ tests/

# Type checking with mypy
mypy netsnoop/
```

## Project Structure

```
netsnoop/
├── cli/           # Command-line interface
├── core/          # Core utilities (result types, validation, async helpers)
└── net/           # Network modules
    ├── dns.py     # DNS resolution and reverse lookup
    ├── ping.py    # ICMP ping utilities
    ├── trace.py   # Traceroute functionality
    ├── scan.py    # TCP port scanning
    ├── tls.py     # TLS/SSL inspection
    ├── http.py    # HTTP inspection with redirect following
    └── check.py   # Comprehensive connectivity checks
```

## Report Types

NetSnoop uses different report types for each diagnostic:

| Module | Report Type | Description |
|--------|-------------|-------------|
| `core` | `Result` | Generic result with status, target, latency, and details |
| `check` | `CheckReport` | Multi-step connectivity check with DNS, TCP, TLS, HTTP steps |
| `http` | `HttpReport` | HTTP inspection with redirect chain (list of `HttpHop`) |
| `tls` | `TlsReport` | TLS certificate and handshake information |
| `scan` | `ScanReport` | Port scan results with per-port findings |

## Operational Notes

> **Note**: Testing was primarily performed on Windows. Other platforms (macOS, Linux) should work but have not been extensively tested.

- **Cross-platform**: ICMP probes adapt flags for Windows vs POSIX and surface permission issues when raw ICMP is unavailable. HTTP and TLS helpers normalize IPv6 bracketed hosts.
- **Exit codes**: `0` (success), `1` (partial failures such as timeouts/closed ports), `2` (invalid usage), `3` (unexpected errors).
- **Output schema and troubleshooting guides** live in the `docs/` directory.