"""Unit tests for netsnoop.net.ping module."""

import pytest

from netsnoop.net.ping import PingCommand, _parse_ping_output, _select_ping_command, ping_host


class TestPingCommand:
    """Tests for the PingCommand class."""

    def test_to_argv(self):
        """Test building command line arguments."""
        cmd = PingCommand("ping", ["-n", "4"])
        argv = cmd.to_argv("example.com")
        assert argv == ["ping", "-n", "4", "example.com"]

    def test_to_argv_empty_args(self):
        """Test building command with no args."""
        cmd = PingCommand("ping", [])
        argv = cmd.to_argv("localhost")
        assert argv == ["ping", "localhost"]


class TestParsePingOutput:
    """Tests for the _parse_ping_output function."""

    def test_parse_windows_output_success(self):
        """Test parsing successful Windows ping output."""
        output = """
Pinging 1.1.1.1 with 32 bytes of data:
Reply from 1.1.1.1: bytes=32 time=12ms TTL=57
Reply from 1.1.1.1: bytes=32 time=11ms TTL=57
Reply from 1.1.1.1: bytes=32 time=12ms TTL=57
Reply from 1.1.1.1: bytes=32 time=11ms TTL=57

Ping statistics for 1.1.1.1:
    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),
Approximate round trip times in milli-seconds:
    Minimum = 11ms, Maximum = 12ms, Average = 11ms
"""
        stats = _parse_ping_output(output)
        assert stats["sent"] == 4
        assert stats["received"] == 4
        assert stats["loss_percent"] == 0.0
        assert stats["rtt"]["min_ms"] == 11.0
        assert stats["rtt"]["max_ms"] == 12.0
        assert stats["rtt"]["avg_ms"] == 11.0

    def test_parse_windows_output_partial_loss(self):
        """Test parsing Windows ping output with packet loss."""
        output = """
Ping statistics for 10.0.0.1:
    Packets: Sent = 4, Received = 2, Lost = 2 (50% loss),
"""
        stats = _parse_ping_output(output)
        assert stats["sent"] == 4
        assert stats["received"] == 2
        assert stats["loss_percent"] == 50.0

    def test_parse_empty_output(self):
        """Test parsing empty output returns None values."""
        stats = _parse_ping_output("")
        assert stats["sent"] is None
        assert stats["received"] is None
        assert stats["loss_percent"] is None
        assert stats["rtt"] is None


class TestSelectPingCommand:
    """Tests for the _select_ping_command function."""

    def test_select_command_returns_ping_command(self):
        """Test that select returns a PingCommand on Windows."""
        cmd = _select_ping_command(is_ipv6=False, timeout=3.0, count=4, interval=1.0)
        # On Windows, ping should be available
        if cmd is not None:
            assert isinstance(cmd, PingCommand)
            assert "ping" in cmd.executable.lower()


class TestPingHost:
    """Tests for the ping_host function."""

    def test_timeout_validation_zero(self):
        """Test that zero timeout raises ValueError."""
        with pytest.raises(ValueError, match="timeout must be greater than 0"):
            ping_host("localhost", timeout=0)

    def test_timeout_validation_negative(self):
        """Test that negative timeout raises ValueError."""
        with pytest.raises(ValueError, match="timeout must be greater than 0"):
            ping_host("localhost", timeout=-1.0)

    def test_ping_localhost(self):
        """Test pinging localhost returns a result."""
        result = ping_host("127.0.0.1", count=1, timeout=5.0)
        # Should return a Result, may or may not succeed depending on ICMP permissions
        assert result.target == "127.0.0.1"
