
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .core.exiftool_analyzer import ExifToolAnalyzer
from .core.file_detector import FileDetector
from .core.header_analyzer import HeaderAnalyzer
from .core.plugin_manager import PluginManager


IMAGE_FORMATS = {"png", "bmp"}
TEXT_PREVIEW_EXTENSIONS = {".txt", ".md"}
MAX_TEXT_PREVIEW_BYTES = 4096


def build_parser() -> argparse.ArgumentParser:
    """Create the command-line interface with three operations."""

    parser = argparse.ArgumentParser(
        description=(
            "Multi-Format Steganography and Digital Forensics Toolkit"
        ),
        epilog=(
            "Available operations: analyze, embed and extract."
        ),
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
    )

    # ANALYZE COMMAND
    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Perform forensic analysis on a supported file.",
    )

    analyze_parser.add_argument(
        "file",
        type=Path,
        help="Path of the file to analyze.",
    )

    analyze_parser.add_argument(
        "--report",
        type=Path,
        help="Optional path to save the JSON analysis report.",
    )

    # EMBED COMMAND
    embed_parser = subparsers.add_parser(
        "embed",
        help="Embed a payload file into a PNG or BMP image.",
    )

    embed_parser.add_argument(
        "carrier",
        type=Path,
        help="PNG or BMP image used as the carrier.",
    )

    embed_parser.add_argument(
        "payload",
        type=Path,
        help="File whose contents should be embedded.",
    )

    embed_parser.add_argument(
        "--output",
        type=Path,
        required=True,
        help="Path where the new image will be saved.",
    )

    # EXTRACT COMMAND
    extract_parser = subparsers.add_parser(
        "extract",
        help="Extract a payload from a PNG or BMP image.",
    )

    extract_parser.add_argument(
        "carrier",
        type=Path,
        help="PNG or BMP image containing the payload.",
    )

    extract_parser.add_argument(
        "--output",
        type=Path,
        required=True,
        help="Directory where the recovered file will be saved.",
    )

    return parser


def _discover_image_plugin(
    carrier_path: Path,
    manager: PluginManager,
) -> tuple[str, Any]:
    """Identify the carrier and return its registered image plugin."""

    detector = FileDetector()
    detected_format = detector.detect(carrier_path)

    if detected_format not in IMAGE_FORMATS:
        raise ValueError(
            "Payload embedding and extraction currently support "
            "PNG and BMP images only."
        )

    manager.discover_plugins()

    plugin = manager.get_plugin(detected_format)

    return detected_format, plugin


def _run_analysis(args: argparse.Namespace) -> None:
    """Run the existing forensic analysis workflow."""

    detector = FileDetector()
    header_analyzer = HeaderAnalyzer()
    exiftool_analyzer = ExifToolAnalyzer()
    manager = PluginManager()

    detected_format = detector.detect(args.file)

    print(f"\nDetected format: {detected_format.upper()}")

    header_findings = header_analyzer.analyze(
        args.file,
        detected_format,
    )

    print("\nHeader analysis:")
    print(
        json.dumps(
            header_findings,
            indent=2,
            ensure_ascii=False,
        )
    )

    manager.discover_plugins()

    print(
        "\nSupported plugin formats:",
        ", ".join(manager.get_supported_formats()) or "None",
    )

    plugin = manager.get_plugin(detected_format)

    print(f"Selected plugin: {plugin.name}")

    findings = plugin.analyze(args.file)

    findings["header_analysis"] = header_findings

    external_metadata = exiftool_analyzer.analyze(args.file)

    findings["external_metadata"] = external_metadata

    print("\nExifTool status:", external_metadata["status"])

    if external_metadata["status"] == "completed":
        print("ExifTool metadata analysis completed.")
    else:
        print(external_metadata["message"])

    report_json = json.dumps(
        findings,
        indent=2,
        ensure_ascii=False,
    )

    print("\nMedia analysis report:")
    print(report_json)

    if args.report:
        args.report.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        args.report.write_text(
            report_json,
            encoding="utf-8",
        )

        print(f"\nReport saved to: {args.report}")


def _run_embedding(args: argparse.Namespace) -> None:
    """Embed a payload file into a PNG or BMP carrier."""

    manager = PluginManager()

    detected_format, plugin = _discover_image_plugin(
        args.carrier,
        manager,
    )

    print(f"\nDetected carrier format: {detected_format.upper()}")
    print(f"Selected plugin: {plugin.name}")

    output_path = plugin.embed(
        args.carrier,
        args.payload,
        args.output,
    )

    print("\nEmbedding successful!")
    print(f"Carrier image: {args.carrier}")
    print(f"Payload file: {args.payload}")
    print(f"Output image: {output_path}")


def _display_text_preview(recovered_path: Path) -> None:
    """Display a small preview when the recovered file is readable text."""

    if recovered_path.suffix.lower() not in TEXT_PREVIEW_EXTENSIONS:
        return

    raw_data = recovered_path.read_bytes()

    preview_data = raw_data[:MAX_TEXT_PREVIEW_BYTES]

    try:
        preview_text = preview_data.decode("utf-8")
    except UnicodeDecodeError:
        return

    print("\nRecovered text:")
    print(preview_text)

    if len(raw_data) > MAX_TEXT_PREVIEW_BYTES:
        print("\nText preview truncated to 4096 bytes.")


def _run_extraction(args: argparse.Namespace) -> None:
    """Extract a payload and save it in the requested directory."""

    manager = PluginManager()

    detected_format, plugin = _discover_image_plugin(
        args.carrier,
        manager,
    )

    print(f"\nDetected carrier format: {detected_format.upper()}")
    print(f"Selected plugin: {plugin.name}")

    recovered_path = plugin.extract(
        args.carrier,
        args.output,
    )

    print("\nExtraction successful!")
    print(f"Recovered file: {recovered_path}")
    print(f"Saved directory: {recovered_path.parent}")
    print(f"Recovered size: {recovered_path.stat().st_size} bytes")

    _display_text_preview(recovered_path)


def main(argv: list[str] | None = None) -> None:
    """Run the command-line application."""

    parser = build_parser()

    arguments = list(
        argv if argv is not None else sys.argv[1:]
    )

    # Preserve the original command format:
    # python -m infosec_toolkit.cli samples/image.png
    #
    # The old format will automatically be treated as "analyze".
    commands = {"analyze", "embed", "extract"}

    if (
        arguments
        and arguments[0] not in commands
        and arguments[0] not in {"-h", "--help"}
    ):
        arguments.insert(0, "analyze")

    args = parser.parse_args(arguments)

    try:
        if args.command == "analyze":
            _run_analysis(args)

        elif args.command == "embed":
            _run_embedding(args)

        elif args.command == "extract":
            _run_extraction(args)

    except (
        FileNotFoundError,
        ValueError,
        ImportError,
        OSError,
        NotImplementedError,
    ) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
