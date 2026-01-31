"""Unit tests for netsnoop.net.dns module."""

import pytest

from netsnoop.net.dns import resolve_host, reverse_lookup


class TestResolveHost:
    """Tests for the resolve_host function."""

    def test_resolve_localhost(self):
        """Test resolving localhost returns valid result."""
        result = resolve_host("localhost")
        assert result.status == "ok"
        assert result.target == "localhost"
        assert result.latency_ms is not None
        assert "addresses" in result.details

    def test_resolve_invalid_hostname(self):
        """Test resolving invalid hostname returns error."""
        result = resolve_host("this-hostname-should-not-exist-12345.invalid")
        assert result.status == "error"
        assert len(result.errors) > 0

    def test_resolve_with_ipv4_hint(self):
        """Test resolving with IPv4 family hint."""
        result = resolve_host("localhost", family_hint=4)
        assert result.status == "ok"
        # All addresses should be IPv4
        for addr in result.details.get("addresses", []):
            assert addr.get("family") == "ipv4"

    def test_timeout_validation_zero(self):
        """Test that zero timeout raises ValueError."""
        with pytest.raises(ValueError, match="timeout must be greater than 0"):
            resolve_host("localhost", timeout=0)

    def test_timeout_validation_negative(self):
        """Test that negative timeout raises ValueError."""
        with pytest.raises(ValueError, match="timeout must be greater than 0"):
            resolve_host("localhost", timeout=-1.0)


class TestReverseLookup:
    """Tests for the reverse_lookup function."""

    def test_reverse_lookup_localhost(self):
        """Test reverse lookup of 127.0.0.1."""
        result = reverse_lookup("127.0.0.1")
        # May or may not resolve depending on system config
        assert result.target == "127.0.0.1"
        assert result.latency_ms is not None

    def test_timeout_validation_zero(self):
        """Test that zero timeout raises ValueError."""
        with pytest.raises(ValueError, match="timeout must be greater than 0"):
            reverse_lookup("127.0.0.1", timeout=0)

    def test_timeout_validation_negative(self):
        """Test that negative timeout raises ValueError."""
        with pytest.raises(ValueError, match="timeout must be greater than 0"):
            reverse_lookup("127.0.0.1", timeout=-1.0)
