"""Backward-compatible payload CLI entry point.

New users should use the unified `python -m infosec_toolkit.cli` command.
"""
from __future__ import annotations

import sys
from .cli import main as unified_main


def main(argv: list[str] | None = None) -> int:
    arguments = list(argv if argv is not None else sys.argv[1:])
    if not arguments:
        arguments = ["--help"]
    return unified_main(arguments)


if __name__ == "__main__":
    raise SystemExit(main())
