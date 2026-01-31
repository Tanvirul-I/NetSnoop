"""Unit tests for netsnoop.net.http module."""

import pytest

from netsnoop.net.http import HttpHop, HttpReport, _build_headers, _parse_int, http_inspect


class TestParseInt:
    """Tests for the _parse_int helper function."""

    def test_parse_valid_int(self):
        """Test parsing a valid integer string."""
        assert _parse_int("123") == 123

    def test_parse_none(self):
        """Test parsing None returns None."""
        assert _parse_int(None) is None

    def test_parse_invalid_string(self):
        """Test parsing invalid string returns None."""
        assert _parse_int("not-a-number") is None

    def test_parse_empty_string(self):
        """Test parsing empty string returns None."""
        assert _parse_int("") is None


class TestBuildHeaders:
    """Tests for the _build_headers helper function."""

    def test_build_headers_default(self):
        """Test building headers with no overrides."""
        headers = _build_headers(None, None)
        assert headers == {"Connection": "close"}

    def test_build_headers_with_user_agent(self):
        """Test building headers with user agent."""
        headers = _build_headers(None, "test-agent")
        assert headers["User-Agent"] == "test-agent"
        assert headers["Connection"] == "close"

    def test_build_headers_with_host_override(self):
        """Test building headers with host override."""
        headers = _build_headers("custom.host.com", None)
        assert headers["Host"] == "custom.host.com"

    def test_build_headers_with_both(self):
        """Test building headers with both overrides."""
        headers = _build_headers("custom.host.com", "test-agent")
        assert headers["Host"] == "custom.host.com"
        assert headers["User-Agent"] == "test-agent"


class TestHttpHop:
    """Tests for the HttpHop dataclass."""

    def test_http_hop_creation(self):
        """Test creating an HttpHop."""
        hop = HttpHop(
            url="https://example.com",
            status=200,
            reason="OK",
            elapsed_ms=100.0,
            headers={"Content-Type": "text/html"},
            content_length=1024,
            content_type="text/html",
        )
        assert hop.url == "https://example.com"
        assert hop.status == 200
        assert hop.elapsed_ms == 100.0


class TestHttpReport:
    """Tests for the HttpReport dataclass."""

    def test_http_report_creation(self):
        """Test creating an HttpReport."""
        report = HttpReport(
            target="https://example.com",
            method="GET",
            hops=[],
            total_elapsed_ms=100.0,
            error=None,
        )
        assert report.target == "https://example.com"
        assert report.method == "GET"
        assert report.error is None


class TestHttpInspect:
    """Tests for the http_inspect function."""

    def test_timeout_validation_zero(self):
        """Test that zero timeout raises ValueError."""
        with pytest.raises(ValueError, match="timeout must be greater than 0"):
            http_inspect("https://example.com", timeout=0)

    def test_timeout_validation_negative(self):
        """Test that negative timeout raises ValueError."""
        with pytest.raises(ValueError, match="timeout must be greater than 0"):
            http_inspect("https://example.com", timeout=-1.0)

    def test_invalid_method(self):
        """Test that invalid method raises ValueError."""
        with pytest.raises(ValueError, match="Only HEAD and GET methods are supported"):
            http_inspect("https://example.com", method="POST")
