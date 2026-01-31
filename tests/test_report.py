from argparse import Namespace
from datetime import datetime, timezone

from netsnoop.cli.main import _build_report


def test_build_report_contains_metadata():
    started_at = datetime.now(timezone.utc)
    args = Namespace(command="dns", host="example.com", json=True, verbose=False, quiet=False)

    report = _build_report(
        command="dns",
        args=args,
        started_at=started_at,
        duration_ms=12.5,
        results=[{"status": "ok"}],
        errors=[],
        exit_code=0,
    )

    assert report["schema_version"] == "1.1"
    assert report["command"] == "dns"
    assert report["args"]["host"] == "example.com"
    assert report["results"][0]["status"] == "ok"
    assert report["errors"] == []
    assert report["exit_code"] == 0
