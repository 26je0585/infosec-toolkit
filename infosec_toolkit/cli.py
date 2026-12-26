from __future__ import annotations

import argparse
import hashlib
import sys
from getpass import getpass
from pathlib import Path

from .core.exiftool_analyzer import ExifToolAnalyzer
from .core.header_analyzer import HeaderAnalyzer
from .core.payload_crypto import PasswordRequiredError
from .core.payload_processor import PayloadProcessor
from .core.plugin_manager import PluginManager
from .core.reporting import render_report, write_json_report, write_text_report
from .core.safe_io import sanitize_terminal_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="infosec-toolkit",
        description="Multi-Format Steganography and Digital Forensics Toolkit",
        epilog="Run without a command to open the interactive menu.",
    )
    commands = parser.add_subparsers(dest="command")

    analyze = commands.add_parser("analyze", aliases=["analyse"], help="Run complete forensic analysis.")
    analyze.add_argument("file", type=Path, help="File to identify and analyse.")
    analyze.add_argument("--report", type=Path, help="Save the complete JSON report.")
    analyze.add_argument("--text-report", type=Path, help="Save a formatted human-readable report.")
    analyze.add_argument("--no-exiftool", action="store_true", help="Skip optional ExifTool metadata inspection.")
    analyze.add_argument("--bit-planes", type=Path, metavar="DIR", help="Export 24 RGB bit-plane PNG images into DIR.")
    analyze.add_argument("--spectrogram", type=Path, metavar="PNG", help="Export a WAV spectrogram image to PNG.")

    embed = commands.add_parser("embed", help="Embed a payload in any supported carrier.")
    embed.add_argument("carrier", type=Path, help="Carrier file: PNG, BMP, WAV, TXT, PDF or DOCX.")
    embed.add_argument("payload", type=Path, help="File to embed.")
    embed.add_argument("--output", "-o", type=Path, required=True, help="New carrier output path.")
    embed.add_argument("--encrypt", action="store_true", help="Protect the payload with a password.")

    extract = commands.add_parser("extract", help="Extract an embedded payload.")
    extract.add_argument("carrier", type=Path, help="Carrier file containing the payload.")
    extract.add_argument("--output-dir", "-d", type=Path, default=Path("outputs/recovered"), help="Directory for the recovered file.")

    return parser


def _run_analysis(args: argparse.Namespace) -> dict[str, Any]:
    manager = PluginManager()
    manager.discover_plugins()
    plugin, detected_format = manager.detect_file(args.file)

    print(f"\nDetected format: {detected_format.upper()}")
    print(f"Selected plugin: {sanitize_terminal_text(plugin.name)}")

    findings = plugin.analyze(args.file)
    bit_planes = getattr(args, "bit_planes", None)
    if bit_planes is not None:
        exporter = getattr(plugin, "export_bit_planes", None)
        if exporter is None:
            raise ValueError("Bit-plane export is available for supported image files only.")
        paths = exporter(args.file, bit_planes)
        print(f"Exported {len(paths)} bit-plane images to: {sanitize_terminal_text(bit_planes)}")
    spectrogram = getattr(args, "spectrogram", None)
    if spectrogram is not None:
        if detected_format != "wav":
            raise ValueError("Spectrogram export requires a WAV file.")
        from .plugins.image.plugin import ImagePlugin
        ImagePlugin.export_spectrogram(args.file, spectrogram)
        print(f"Spectrogram image saved to: {sanitize_terminal_text(spectrogram)}")
    findings["header_analysis"] = HeaderAnalyzer().analyze(args.file, detected_format)
    if not args.no_exiftool:
        findings["external_metadata"] = ExifToolAnalyzer().analyze(args.file)

    human_report = render_report(findings, title=f"{detected_format.upper()} FORENSIC ANALYSIS")
    print("\n" + human_report)

    if args.report:
        write_json_report(findings, args.report)
        print(f"\nComplete JSON report saved to: {sanitize_terminal_text(args.report)}")
    if args.text_report:
        write_text_report(findings, args.text_report, title=f"{detected_format.upper()} FORENSIC ANALYSIS")
        print(f"Human-readable report saved to: {sanitize_terminal_text(args.text_report)}")
    return findings


def _request_new_password() -> str:
    password = getpass("New payload password: ")
    confirmation = getpass("Confirm payload password: ")
    if password != confirmation:
        raise ValueError("The two passwords do not match.")
    if len(password) < 8:
        raise ValueError("Password must contain at least 8 characters.")
    return password


def _run_embedding(args: argparse.Namespace) -> Path:
    password = _request_new_password() if args.encrypt else None
    output_path = PayloadProcessor.embed(
        args.carrier,
        args.payload,
        args.output,
        password=password,
    )
    print("\nEmbedding successful!")
    selected_plugin = PayloadProcessor._get_plugin(args.carrier)
    print(f"Carrier plugin: {selected_plugin.name}")
    print(f"Carrier: {sanitize_terminal_text(args.carrier)}")
    print(f"Payload: {sanitize_terminal_text(args.payload)}")
    print(f"Payload SHA-256: {hashlib.sha256(args.payload.read_bytes()).hexdigest()}")
    print(f"Password protection: {'Enabled' if password is not None else 'Disabled'}")
    print(f"Output carrier: {sanitize_terminal_text(output_path)}")
    return output_path


def _run_extraction(args: argparse.Namespace) -> Path:
    try:
        recovered_path = PayloadProcessor.extract(args.carrier, args.output_dir)
    except PasswordRequiredError:
        password = getpass("Enter payload password: ")
        if not password:
            raise ValueError("A password is required to extract this payload.")
        recovered_path = PayloadProcessor.extract(
            args.carrier,
            args.output_dir,
            password=password,
        )
    print("\nExtraction successful!")
    print(f"Recovered file: {sanitize_terminal_text(recovered_path)}")
    print(f"Saved directory: {sanitize_terminal_text(recovered_path.parent)}")
    print(f"Recovered size: {recovered_path.stat().st_size:,} bytes")
    digest = hashlib.sha256(recovered_path.read_bytes()).hexdigest()
    print(f"Recovered SHA-256: {digest}")
    if recovered_path.suffix.lower() in {".txt", ".md", ".csv", ".json"}:
        try:
            content = recovered_path.read_text(encoding="utf-8")
            preview = content[:2000]
            print("\nRecovered text preview")
            print("-" * 40)
            print(sanitize_terminal_text(preview))
            if len(content) > len(preview):
                print("\n[Preview shortened. The complete file is saved above.]")
        except (UnicodeDecodeError, OSError):
            pass
    return recovered_path


def _interactive_menu() -> int:
    while True:
        print("\n" + "=" * 62)
        print("INFOSEC TOOLKIT".center(62))
        print("Multi-Format Steganography & Digital Forensics".center(62))
        print("=" * 62)
        print("1. Analyse a file")
        print("2. Embed a payload")
        print("3. Extract a payload")
        print("4. List supported formats")
        print("5. Exit")
        choice = input("\nChoose an option [1-5]: ").strip()
        try:
            if choice == "1":
                file_path = Path(input("File to analyse: ").strip().strip('"'))
                report_path = input("JSON report path (Enter to skip): ").strip().strip('"')
                text_path = input("Text report path (Enter to skip): ").strip().strip('"')
                args = argparse.Namespace(
                    file=file_path,
                    report=Path(report_path) if report_path else None,
                    text_report=Path(text_path) if text_path else None,
                    no_exiftool=False,
                    bit_planes=None,
                    spectrogram=None,
                )
                _run_analysis(args)
            elif choice == "2":
                carrier = Path(input("Carrier file: ").strip().strip('"'))
                payload = Path(input("Payload file: ").strip().strip('"'))
                output = Path(input("New carrier output path: ").strip().strip('"'))
                protect = input("Enable password protection? [y/N]: ").strip().lower() in {"y", "yes"}
                args = argparse.Namespace(carrier=carrier, payload=payload, output=output, encrypt=protect)
                _run_embedding(args)
            elif choice == "3":
                carrier = Path(input("Carrier file: ").strip().strip('"'))
                output_dir_raw = input("Output directory [outputs/recovered]: ").strip().strip('"')
                args = argparse.Namespace(carrier=carrier, output_dir=Path(output_dir_raw) if output_dir_raw else Path("outputs/recovered"))
                _run_extraction(args)
            elif choice == "4":
                formats = PayloadProcessor.supported_formats()
                print("Supported carrier formats: " + ", ".join(value.upper() for value in formats))
            elif choice == "5":
                print("Goodbye.")
                return 0
            else:
                print("Please choose a number from 1 to 5.")
        except (FileNotFoundError, FileExistsError, ValueError, OSError, ImportError) as error:
            print(f"\nError: {sanitize_terminal_text(error)}", file=sys.stderr)
        input("\nPress Enter to return to the menu...")


def main(argv: list[str] | None = None) -> int:
    arguments = list(argv if argv is not None else sys.argv[1:])
    if not arguments:
        return _interactive_menu()

    # Preserve the original shorthand: `python -m infosec_toolkit.cli file.png`.
    commands = {"analyze", "analyse", "embed", "extract", "-h", "--help"}
    if arguments[0] not in commands:
        arguments.insert(0, "analyze")

    parser = build_parser()
    args = parser.parse_args(arguments)
    try:
        if args.command in {"analyze", "analyse"}:
            _run_analysis(args)
        elif args.command == "embed":
            _run_embedding(args)
        elif args.command == "extract":
            _run_extraction(args)
        return 0
    except (FileNotFoundError, FileExistsError, ValueError, ImportError, OSError, NotImplementedError) as error:
        parser.error(sanitize_terminal_text(error))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
