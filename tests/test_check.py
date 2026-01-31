"""Unit tests for netsnoop.net.check module."""

import pytest

from netsnoop.net.check import CheckReport, CheckStep, run_check


class TestCheckStep:
    """Tests for the CheckStep dataclass."""

    def test_check_step_creation(self):
        """Test creating a CheckStep."""
        step = CheckStep(name="dns", status="ok", detail="127.0.0.1", latency_ms=5.0)
        assert step.name == "dns"
        assert step.status == "ok"
        assert step.detail == "127.0.0.1"
        assert step.latency_ms == 5.0


class TestCheckReport:
    """Tests for the CheckReport dataclass."""

    def test_to_dict(self):
        """Test converting CheckReport to dictionary."""
        steps = [
            CheckStep(name="dns", status="ok", detail="127.0.0.1", latency_ms=5.0),
            CheckStep(name="tcp:80", status="ok", detail="127.0.0.1", latency_ms=10.0),
        ]
        report = CheckReport(target="example.com", steps=steps, resolved=["127.0.0.1"])

        result = report.to_dict()
        assert result["target"] == "example.com"
        assert result["resolved"] == ["127.0.0.1"]
        assert len(result["steps"]) == 2
        assert result["steps"][0]["name"] == "dns"

    def test_to_dict_empty_steps(self):
        """Test to_dict with no steps."""
        report = CheckReport(target="example.com", steps=[], resolved=[])
        result = report.to_dict()
        assert result["target"] == "example.com"
        assert result["steps"] == []
        assert result["resolved"] == []


class TestRunCheck:
    """Tests for the run_check function."""

    @pytest.mark.asyncio
    async def test_timeout_validation_zero(self):
        """Test that zero timeout raises ValueError."""
        with pytest.raises(ValueError, match="timeout must be greater than 0"):
            await run_check("localhost", tcp_port=None, http_url=None, timeout=0, family_hint=None)

    @pytest.mark.asyncio
    async def test_timeout_validation_negative(self):
        """Test that negative timeout raises ValueError."""
        with pytest.raises(ValueError, match="timeout must be greater than 0"):
            await run_check("localhost", tcp_port=None, http_url=None, timeout=-1.0, family_hint=None)

    @pytest.mark.asyncio
    async def test_run_check_dns_only(self):
        """Test run_check with DNS resolution only."""
        report = await run_check(
            target="localhost",
            tcp_port=None,
            http_url=None,
            timeout=5.0,
            family_hint=None,
        )
        assert report.target == "localhost"
        assert len(report.steps) >= 1
        assert report.steps[0].name == "dns"
