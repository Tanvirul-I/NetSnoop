import pytest

from netsnoop.net.scan import parse_ports


def test_parse_ports_range_and_list():
    ports = parse_ports("22,80,443,1000-1002")
    assert ports[:3] == [22, 80, 443]
    assert ports[-3:] == [1000, 1001, 1002]
    assert len(ports) == 6


@pytest.mark.parametrize(
    "value,expected",
    [
        ("1-3,3,3", [1, 2, 3]),
        (" 80 , 443 ", [80, 443]),
        ("0,70000,8080", [8080]),
    ],
)
def test_parse_ports_filters_invalid_and_duplicates(value, expected):
    assert parse_ports(value) == expected
