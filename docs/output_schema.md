# Output schema

All commands emit a common envelope when `--json` is supplied.

- `schema_version` (str): version of the report format.
- `command` (str): subcommand invoked.
- `args` (object): sanitized argument map (private/None values pruned).
- `started_at` (ISO8601 str): UTC timestamp when the command began.
- `duration_ms` (float): wall-clock duration.
- `results` (list): command-specific payloads.
- `errors` (list[str]): human-readable errors.
- `exit_code` (int): process exit code (see `exit_codes.md`).

## Command payloads

- `dns`: list of resolver results with addresses and error strings.
- `ping`: latency and RTT statistics parsed from system ping output.
- `trace`: hop list with latencies and resolution data.
- `scan`: flattened port findings including address, port, status, latency, banner, and error.
- `check`: ordered step pipeline describing DNS → TCP → TLS → HTTP states.
- `http`: redirect hop chain with status, headers, and timing.
- `tls`: TLS handshake metadata (version, cipher, certificate, warnings, errors).
