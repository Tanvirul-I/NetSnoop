"""CLI entrypoint helpers for NetSnoop."""

from netsnoop import __version__

__all__ = ["__version__", "app"]


def app() -> None:
    from netsnoop.cli.main import main

    main()
