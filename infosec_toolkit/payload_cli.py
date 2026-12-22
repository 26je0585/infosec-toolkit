
from __future__ import annotations

import argparse
import sys
from getpass import getpass
from pathlib import Path

from .core.payload_crypto import PasswordRequiredError
from .core.payload_processor import PayloadProcessor


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="infosec-payload",
        description=(
            "Embed and extract payload packages in supported media carriers."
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

    embed_parser.add_argument(
        "--encrypt",
        action="store_true",
        help="Encrypt the payload with a password before embedding.",
    )

    extract_parser = commands.add_parser(
        "extract",
        help="Recover a payload from a carrier.",
    )

    extract_parser.add_argument(
        "carrier",
        type=Path,
        help="Carrier containing the payload",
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
            password = None

            if args.encrypt:
                password = getpass("New payload password: ")
                confirmation = getpass("Confirm payload password: ")

                if password != confirmation:
                    raise ValueError(
                        "The two passwords do not match."
                    )

                if not password:
                    raise ValueError(
                        "Password cannot be empty."
                    )

            result = PayloadProcessor.embed(
                args.carrier,
                args.payload,
                args.output,
                password=password,
            )

            if args.encrypt:
                print(f"Password-protected embedding successful: {result}")
            else:
                print(f"Embedding successful: {result}")

        else:
            try:
                result = PayloadProcessor.extract(
                    args.carrier,
                    args.output_dir,
                )

            except PasswordRequiredError:
                password = getpass("Enter payload password: ")

                if not password:
                    raise ValueError(
                        "A password is required to extract this payload."
                    )

                result = PayloadProcessor.extract(
                    args.carrier,
                    args.output_dir,
                    password=password,
                )

            print(f"Extraction successful: {result}")

        return 0

    except (
        FileNotFoundError,
        FileExistsError,
        ValueError,
        OSError,
        EOFError,
    ) as error:
        print(
            f"Error: {error}",
            file=sys.stderr,
        )

        return 2


if __name__ == "__main__":
    raise SystemExit(main())
