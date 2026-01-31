"""Unit tests for netsnoop.net.trace module."""

import pytest

from netsnoop.net.trace import traceroute


class TestTraceroute:
    """Tests for the traceroute function."""

    def test_timeout_validation_zero(self):
        """Test that zero timeout raises ValueError."""
        with pytest.raises(ValueError, match="timeout must be greater than 0"):
            traceroute("localhost", timeout=0)

    def test_timeout_validation_negative(self):
        """Test that negative timeout raises ValueError."""
        with pytest.raises(ValueError, match="timeout must be greater than 0"):
            traceroute("localhost", timeout=-1.0)

    def test_traceroute_localhost(self):
        """Test traceroute to localhost returns a result."""
        result = traceroute("127.0.0.1", max_hops=3, timeout=2.0)
        assert result.target == "127.0.0.1"
        assert result.latency_ms is not None

    def test_traceroute_with_no_resolve(self):
        """Test traceroute with DNS resolution disabled."""
        result = traceroute("127.0.0.1", resolve=False, max_hops=3, timeout=2.0)
        assert result.target == "127.0.0.1"

    def test_traceroute_with_family_hint_ipv4(self):
        """Test traceroute with IPv4 family hint."""
        result = traceroute("127.0.0.1", family_hint=4, max_hops=3, timeout=2.0)
        assert result.target == "127.0.0.1"
