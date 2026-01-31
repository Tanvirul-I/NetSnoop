import pytest

from netsnoop.net.tls import _parse_endpoint


@pytest.mark.parametrize(
    "endpoint,host,port",
    [
        ("example.com:443", "example.com", 443),
        ("[2001:db8::1]:8443", "2001:db8::1", 8443),
    ],
)
def test_parse_endpoint_accepts_ipv4_and_ipv6(endpoint, host, port):
    parsed_host, parsed_port = _parse_endpoint(endpoint)
    assert parsed_host == host
    assert parsed_port == port


def test_parse_endpoint_rejects_missing_port():
    with pytest.raises(ValueError):
        _parse_endpoint("[2001:db8::1]")
