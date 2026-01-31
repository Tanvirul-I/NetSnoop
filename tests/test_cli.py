from netsnoop.cli.main import build_parser


def test_cli_help_shows_commands():
    parser = build_parser()
    help_text = parser.format_help()
    assert "dns" in help_text
    assert "ping" in help_text
    assert "trace" in help_text
    assert "scan" in help_text
    assert "check" in help_text
    assert "http" in help_text
    assert "tls" in help_text


def test_dns_help_lists_options():
    parser = build_parser()
    dns_parser = parser._subparsers._group_actions[0].choices["dns"]
    help_text = dns_parser.format_help()
    assert "Hostname" in help_text or "Target host" in help_text
