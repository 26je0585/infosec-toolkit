from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .core.payload_processor import PayloadProcessor


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="infosec-payload",
        description=(
            "Embed and extract custom payload packages "
            "in supported media carriers."
        ),
    )

    commands = parser.add_subparsers(
        dest="command",
        required=True,
    )

    embed_parser = commands.add_parser(
        "embed",
        help="Embed a file into a carrier.",
    )

    embed_parser.add_argument(
        "carrier",
        type=Path,
        help="PNG/BMP/WAV/TXT/PDF/DOCX carrier file",
    )

    embed_parser.add_argument(
        "payload",
        type=Path,
        help="File to embed",
    )

    embed_parser.add_argument(
        "--output",
        "-o",
        type=Path,
        required=True,
        help="New output carrier path",
    )

    extract_parser = commands.add_parser(
        "extract",
        help="Recover a payload from a carrier.",
    )

    extract_parser.add_argument(
        "carrier",
        type=Path,
        help="Carrier containing the custom payload package",
    )

    extract_parser.add_argument(
        "--output-dir",
        "-d",
        type=Path,
        default=Path("outputs/recovered"),
        help="Directory for the recovered file",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "embed":
            result = PayloadProcessor.embed(
                args.carrier,
                args.payload,
                args.output,
            )

            print(f"Embedding successful: {result}")

        else:
            result = PayloadProcessor.extract(
                args.carrier,
                args.output_dir,
            )

            print(f"Extraction successful: {result}")

        return 0

    except (
        FileNotFoundError,
        FileExistsError,
        ValueError,
        OSError,
    ) as error:
        print(
            f"Error: {error}",
            file=sys.stderr,
        )

        return 2


if __name__ == "__main__":
    raise SystemExit(main())