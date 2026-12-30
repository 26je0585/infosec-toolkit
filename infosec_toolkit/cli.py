from __future__ import annotations

import argparse
import hashlib
import logging
import shutil
import sys
from getpass import getpass
from pathlib import Path
from typing import Any

from .core.exiftool_analyzer import ExifToolAnalyzer
from .core.header_analyzer import HeaderAnalyzer
from .core.payload_crypto import PasswordRequiredError
from .core.payload_processor import PayloadProcessor
from .core.plugin_manager import PluginManager
from .core.reporting import print_compact_report, render_full_report, write_json_report, write_text_report
from .core.safe_io import sanitize_terminal_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="infosec-toolkit",
        description="Multi-Format Steganography and Digital Forensics Toolkit",
        epilog="Run without a command to open the interactive menu.",
    )
    parser.add_argument("--version", action="version", version="%(prog)s 1.0.0")
    commands = parser.add_subparsers(dest="command")

    analyze = commands.add_parser("analyze", aliases=["analyse"], help="Run complete forensic analysis.")
    analyze.add_argument("file", type=Path, help="File to identify and analyse.")
    analyze.add_argument("--report", type=Path, help="Save the complete JSON report.")
    analyze.add_argument("--text-report", type=Path, help="Save a formatted human-readable report.")
    analyze.add_argument("--no-exiftool", action="store_true", help="Skip optional ExifTool metadata inspection.")
    analyze.add_argument("--bit-planes", type=Path, metavar="DIR", help="Export RGB bit-plane PNG images into DIR.")
    analyze.add_argument("--include-alpha-plane", action="store_true", help="Also export the alpha channel's eight bit planes when available.")
    analyze.add_argument("--lsb-views", type=Path, metavar="DIR", help="Export RGB/BGR and optional alpha LSB views plus packed byte streams.")
    analyze.add_argument("--lsb-bit-order", choices=("both", "msb", "lsb"), default="both", help="Packing order for exported LSB candidate byte streams.")
    analyze.add_argument("--spectrogram", type=Path, metavar="PNG", help="Export a WAV spectrogram image to PNG.")
    analyze.add_argument("--video-frames", type=Path, metavar="DIR", help="Export up to 12 evenly spaced video frames as PNGs.")
    analyze.add_argument("--full-report", action="store_true", help="Print the detailed report in the terminal, even when saving a report file.")

    embed = commands.add_parser("embed", help="Embed a payload in any supported carrier.")
    embed.add_argument("carrier", type=Path, help="Carrier: PNG, BMP, WAV, TXT/MD/CSV/JSON, PDF, DOCX, ZIP or supported video.")
    embed.add_argument("payload", type=Path, help="File to embed.")
    embed.add_argument("--output", "-o", type=Path, required=True, help="New carrier output path.")
    embed.add_argument("--encrypt", action="store_true", help="Protect the payload with a password.")

    extract = commands.add_parser("extract", help="Extract an embedded payload.")
    extract.add_argument("carrier", type=Path, help="Carrier file containing the payload.")
    extract.add_argument("--output-dir", "-d", type=Path, default=Path("outputs/extracted"), help="Directory for recovered files (default: outputs/extracted).")
    extract.add_argument("--output-name", type=str, help="Optional recovered filename; must be a simple filename, not a path.")
    extract.add_argument("--carrier-dir", type=Path, default=Path("outputs/carriers"), help="Directory for a separate copy of the input carrier (default: outputs/carriers).")
    extract.add_argument("--require-encrypted", action="store_true", help="Refuse an unencrypted payload instead of silently accepting it.")

    video_check = commands.add_parser("verify-video", help="Compare payload recovery before and after a video re-encode.")
    video_check.add_argument("original_embedded", type=Path, help="Original embedded lossless video.")
    video_check.add_argument("reencoded", type=Path, help="Re-encoded video to test.")
    video_check.add_argument("--report", type=Path, help="Save the comparison result as JSON.")

    return parser



def _run_with_progress(message: str, operation):
    """Show a Rich status spinner on an interactive terminal, never in pipes/tests."""
    if not getattr(sys.stdout, "isatty", lambda: False)():
        return operation()
    try:
        from rich.console import Console
    except ImportError:
        return operation()
    console = Console(file=sys.stdout, highlight=False, soft_wrap=True)
    with console.status(f"[cyan]{sanitize_terminal_text(message)}...[/cyan]", spinner="dots"):
        return operation()

def _run_analysis(args: argparse.Namespace) -> dict[str, Any]:
    manager = PluginManager()
    manager.discover_plugins()
    try:
        plugin, detected_format = manager.detect_file(args.file)
    except Exception:
        for warning in manager.discovery_warnings:
            print(f"Plugin warning: {sanitize_terminal_text(warning)}", file=sys.stderr)
        raise

    print(f"\nDetected format: {detected_format.upper()}")
    print(f"Selected plugin: {sanitize_terminal_text(plugin.name)}")
    for warning in manager.discovery_warnings:
        print(f"Plugin warning: {sanitize_terminal_text(warning)}", file=sys.stderr)

    findings = _run_with_progress(
        f"Analysing {detected_format.upper()} content and forensic indicators",
        lambda: plugin.analyze(args.file),
    )
    bit_planes = getattr(args, "bit_planes", None)
    if bit_planes is not None:
        exporter = getattr(plugin, "export_bit_planes", None)
        if exporter is None:
            raise ValueError("Bit-plane export is available for supported image files only.")
        paths = exporter(args.file, bit_planes, include_alpha=getattr(args, "include_alpha_plane", False))
        print(f"Exported {len(paths)} bit-plane images to: {sanitize_terminal_text(bit_planes)}")
    lsb_views = getattr(args, "lsb_views", None)
    if lsb_views is not None:
        exporter = getattr(plugin, "export_lsb_views", None)
        if exporter is None:
            raise ValueError("LSB view export is available for supported image files only.")
        paths = exporter(
            args.file,
            lsb_views,
            include_alpha=getattr(args, "include_alpha_plane", False),
            bit_order=getattr(args, "lsb_bit_order", "both"),
        )
        print(f"Exported {len(paths)} LSB view/byte-stream files to: {sanitize_terminal_text(lsb_views)}")
    video_frames = getattr(args, "video_frames", None)
    if video_frames is not None:
        exporter = getattr(plugin, "export_sampled_frames", None)
        if exporter is None:
            raise ValueError("Video frame export requires a supported video file.")
        paths = exporter(args.file, video_frames)
        print(f"Exported {len(paths)} sampled video frames to: {sanitize_terminal_text(video_frames)}")
    spectrogram = getattr(args, "spectrogram", None)
    if spectrogram is not None:
        if detected_format != "wav":
            raise ValueError("Spectrogram export requires a WAV file.")
        exporter = getattr(plugin, "export_spectrogram", None)
        if exporter is None:
            raise ValueError("The selected audio plugin does not provide spectrogram export.")
        exporter(args.file, spectrogram)
        print(f"Spectrogram image saved to: {sanitize_terminal_text(spectrogram)}")
    findings["header_analysis"] = _run_with_progress(
        "Checking headers, appended data and embedded signatures",
        lambda: HeaderAnalyzer().analyze(args.file, detected_format),
    )
    if not args.no_exiftool:
        findings["external_metadata"] = _run_with_progress(
            "Inspecting external metadata with ExifTool when available",
            lambda: ExifToolAnalyzer().analyze(args.file),
        )

    print()
    if getattr(args, "full_report", False):
        print(render_full_report(findings, title=f"{detected_format.upper()} FULL FORENSIC REPORT"))
    else:
        # Always show the focused findings section, even when saving full JSON/text.
        # The exhaustive measurements remain available in the saved report.
        print_compact_report(findings, title=f"{detected_format.upper()} FORENSIC ANALYSIS")

    if args.report:
        write_json_report(findings, args.report)
        print(f"\nComplete JSON report saved to: {sanitize_terminal_text(args.report)}")
    if args.text_report:
        write_text_report(findings, args.text_report, title=f"{detected_format.upper()} FORENSIC ANALYSIS")
        print(f"Human-readable report saved to: {sanitize_terminal_text(args.text_report)}")
    return findings


def _request_new_password() -> str:
    if not sys.stdin.isatty():
        raise ValueError("Password entry requires an interactive terminal so the password is not echoed.")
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
    for warning in PayloadProcessor.last_discovery_warnings:
        print(f"Plugin warning: {sanitize_terminal_text(warning)}", file=sys.stderr)
    print("\nEmbedding successful!")
    selected_plugin = PayloadProcessor._get_plugin(args.carrier)
    print(f"Carrier plugin: {selected_plugin.name}")
    print(f"Carrier: {sanitize_terminal_text(args.carrier)}")
    print(f"Payload: {sanitize_terminal_text(args.payload)}")
    print(f"Payload SHA-256: {hashlib.sha256(args.payload.read_bytes()).hexdigest()}")
    print(f"Password protection: {'Enabled' if password is not None else 'Disabled'}")
    print(f"Output carrier: {sanitize_terminal_text(output_path)}")
    return output_path


def _copy_carrier_without_overwrite(carrier_path: Path, carrier_dir: Path) -> Path:
    """Copy the input carrier to a separate directory without overwriting.

    A numbered suffix is used when a carrier with the same filename already
    exists. The copy is a single file; directory trees are never merged.
    """
    carrier_path = Path(carrier_path)
    carrier_dir = Path(carrier_dir)
    if not carrier_path.is_file():
        raise FileNotFoundError(f"Carrier file not found: {carrier_path}")

    carrier_dir.mkdir(parents=True, exist_ok=True)
    original_name = carrier_path.name
    original = Path(original_name)
    suffix = original.suffix
    stem = original_name[:-len(suffix)] if suffix else original_name

    for number in range(1, 10_001):
        candidate_name = original_name if number == 1 else f"{stem} ({number}){suffix}"
        target = carrier_dir / candidate_name
        try:
            with carrier_path.open("rb") as source, target.open("xb") as destination:
                shutil.copyfileobj(source, destination)
            return target
        except FileExistsError:
            continue
        except Exception:
            # Remove only the partial file created by this call.
            try:
                target.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    raise FileExistsError("Could not find an unused carrier filename after 10,000 attempts.")


def _run_extraction(args: argparse.Namespace) -> Path:
    carrier_dir = Path(getattr(args, "carrier_dir", Path("outputs/carriers")))
    recovered_dir = Path(args.output_dir)
    resolved_carrier_dir = carrier_dir.resolve()
    resolved_recovered_dir = recovered_dir.resolve()
    if (
        resolved_carrier_dir == resolved_recovered_dir
        or resolved_carrier_dir in resolved_recovered_dir.parents
        or resolved_recovered_dir in resolved_carrier_dir.parents
    ):
        raise ValueError(
            "Carrier copies and recovered payloads must use separate, non-overlapping directories."
        )

    try:
        recovered_path = PayloadProcessor.extract(
            args.carrier,
            recovered_dir,
            require_encrypted=getattr(args, "require_encrypted", False),
            output_name=getattr(args, "output_name", None),
        )
    except PasswordRequiredError:
        if not sys.stdin.isatty():
            raise ValueError("Password entry requires an interactive terminal so the password is not echoed.")
        password = getpass("Enter payload password: ")
        if not password:
            raise ValueError("A password is required to extract this payload.")
        recovered_path = PayloadProcessor.extract(
            args.carrier,
            recovered_dir,
            password=password,
            require_encrypted=getattr(args, "require_encrypted", False),
            output_name=getattr(args, "output_name", None),
        )

    carrier_copy = _copy_carrier_without_overwrite(args.carrier, carrier_dir)
    for warning in PayloadProcessor.last_discovery_warnings:
        print(f"Plugin warning: {sanitize_terminal_text(warning)}", file=sys.stderr)
    print("\nExtraction successful!")
    print(f"Carrier copy: {sanitize_terminal_text(carrier_copy)}")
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


def _run_video_verification(args: argparse.Namespace) -> dict[str, Any]:
    from .plugins.video.plugin import VideoPlugin

    result = VideoPlugin.verify_reencode(
        args.original_embedded,
        args.reencoded,
        Path("outputs/video-verification"),
    )
    if result.get("stage") == "original_extraction" and "PasswordRequiredError" in str(result.get("error", "")):
        password = getpass("Original video is password-protected. Enter payload password: ")
        if not password:
            raise ValueError("A password is required for this comparison.")
        result = VideoPlugin.verify_reencode(
            args.original_embedded,
            args.reencoded,
            Path("outputs/video-verification"),
            password=password,
        )

    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    console = Console(file=sys.stdout, highlight=False, soft_wrap=True)
    table = Table(show_header=False, expand=False, pad_edge=False)
    table.add_column("Field", style="bold cyan", no_wrap=True)
    table.add_column("Result", overflow="fold")
    survived = result.get("survived_lossy_reencode")
    status = "PAYLOAD SURVIVED" if survived else "PAYLOAD DID NOT SURVIVE / COULD NOT BE VERIFIED"
    table.add_row("Original", sanitize_terminal_text(args.original_embedded))
    table.add_row("Re-encoded", sanitize_terminal_text(args.reencoded))
    table.add_row("Result", status)
    if result.get("original_payload_sha256"):
        table.add_row("Original SHA-256", result["original_payload_sha256"])
    if result.get("reencoded_payload_sha256"):
        table.add_row("Re-encoded SHA-256", result["reencoded_payload_sha256"])
    if result.get("reencoded_extraction_error") or result.get("error"):
        table.add_row("Details", sanitize_terminal_text(result.get("reencoded_extraction_error") or result.get("error")))
    console.print(Panel(table, title="VIDEO RE-ENCODING CHECK", border_style="green" if survived else "yellow", expand=False))
    console.print("[dim]LSB payloads are generally fragile under lossy re-encoding; this is a test of the supplied pair only.[/dim]")
    if args.report:
        write_json_report(result, args.report)
        console.print(f"[dim]JSON result saved to {sanitize_terminal_text(args.report)}[/dim]")
    return result


def _print_interactive_menu() -> None:
    options = [
        ("1", "Analyse a file", "Image, audio, video, document or archive"),
        ("2", "Embed a payload", "Create a new carrier copy"),
        ("3", "Extract a payload", "Recover the original file"),
        ("4", "List supported formats", "See analysis and payload capabilities"),
        ("5", "Verify video re-encoding", "Check whether a payload survives a supplied re-encode"),
        ("6", "Exit", "Close the toolkit"),
    ]
    try:
        from rich import box
        from rich.console import Console
        from rich.panel import Panel
        from rich.table import Table
        console = Console(file=sys.stdout, highlight=False, soft_wrap=True)
        table = Table(box=box.SIMPLE, show_header=False, expand=False, pad_edge=False)
        table.add_column("Key", style="bold cyan", width=4, justify="center")
        table.add_column("Action", style="bold white", no_wrap=True)
        table.add_column("Description", style="dim", overflow="fold")
        for key, action, description in options:
            table.add_row(key, action, description)
        console.print()
        console.print(Panel(table, title="[bold cyan]INFOSEC TOOLKIT[/bold cyan]", subtitle="[dim]Multi-format steganography & digital forensics[/dim]", border_style="cyan", expand=False))
    except ImportError:
        print("\nINFOSEC TOOLKIT — Multi-format steganography & digital forensics")
        for key, action, description in options:
            print(f" {key}  {action:<24} {description}")


def _interactive_menu() -> int:
    while True:
        _print_interactive_menu()
        try:
            choice = input("\nChoose an option [1-6]: ").strip()
        except EOFError:
            print("\nGoodbye.")
            return 0
        try:
            if choice == "1":
                file_path = Path(input("File to analyse: ").strip().strip('"'))
                report_path = input("JSON report path (Enter to skip): ").strip().strip('"')
                text_path = input("Text report path (Enter to skip): ").strip().strip('"')
                detailed = input("Show detailed technical report? [y/N]: ").strip().lower() in {"y", "yes"}
                args = argparse.Namespace(
                    file=file_path,
                    report=Path(report_path) if report_path else None,
                    text_report=Path(text_path) if text_path else None,
                    no_exiftool=False,
                    bit_planes=None,
                    include_alpha_plane=False,
                    lsb_views=None,
                    lsb_bit_order="both",
                    spectrogram=None,
                    video_frames=None,
                    full_report=detailed,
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
                output_dir_raw = input("Output directory [outputs/extracted]: ").strip().strip('"')
                output_name_raw = input("Recovered filename (Enter to keep embedded name): ").strip().strip('"')
                require_encrypted = input("Require password-protected payload? [y/N]: ").strip().lower() in {"y", "yes"}
                args = argparse.Namespace(
                    carrier=carrier,
                    output_dir=Path(output_dir_raw) if output_dir_raw else Path("outputs/extracted"),
                    output_name=output_name_raw or None,
                    carrier_dir=Path("outputs/carriers"),
                    require_encrypted=require_encrypted,
                )
                _run_extraction(args)
            elif choice == "4":
                manager = PluginManager()
                manager.discover_plugins()
                print("\nANALYSIS FORMATS")
                print(", ".join(value.upper() for value in manager.get_supported_formats()))
                print("\nPAYLOAD CARRIERS")
                print(", ".join(value.upper() for value in manager.get_supported_payload_formats()))
                for warning in manager.discovery_warnings:
                    print(f"Plugin warning: {sanitize_terminal_text(warning)}", file=sys.stderr)
            elif choice == "5":
                original = Path(input("Original embedded MKV file: ").strip().strip('"'))
                reencoded = Path(input("Re-encoded video file: ").strip().strip('"'))
                report_raw = input("JSON report path (Enter to skip): ").strip().strip('"')
                _run_video_verification(argparse.Namespace(
                    original_embedded=original,
                    reencoded=reencoded,
                    report=Path(report_raw) if report_raw else None,
                ))
            elif choice == "6":
                print("Goodbye.")
                return 0
            else:
                print("Please choose a number from 1 to 6.")
        except EOFError:
            print("\nGoodbye.")
            return 0
        except Exception as error:
            # CLI and menu errors are intentionally one line; a traceback is
            # reserved for an explicit developer/debugging session.
            print(f"\nError: {sanitize_terminal_text(str(error))}", file=sys.stderr)
        try:
            input("\nPress Enter to return to the menu...")
        except EOFError:
            print("\nGoodbye.")
            return 0


def main(argv: list[str] | None = None) -> int:
    arguments = list(argv if argv is not None else sys.argv[1:])
    if not arguments:
        return _interactive_menu()

    # Preserve the original shorthand: `python -m infosec_toolkit.cli file.png`.
    commands = {"analyze", "analyse", "embed", "extract", "verify-video", "-h", "--help", "--version"}
    if arguments[0] not in commands:
        arguments.insert(0, "analyze")

    PayloadProcessor.last_discovery_warnings = []
    # Keep third-party PDF parser diagnostics out of the interactive output;
    # the CLI translates failures into concise, user-facing messages.
    logging.getLogger("pypdf").setLevel(logging.CRITICAL)
    parser = build_parser()
    args = parser.parse_args(arguments)
    try:
        if args.command in {"analyze", "analyse"}:
            _run_analysis(args)
        elif args.command == "embed":
            _run_embedding(args)
        elif args.command == "extract":
            _run_extraction(args)
        elif args.command == "verify-video":
            _run_video_verification(args)
        return 0
    except Exception as error:
        for warning in PayloadProcessor.last_discovery_warnings:
            print(f"Plugin warning: {sanitize_terminal_text(warning)}", file=sys.stderr)
        print(
            f"Error: {sanitize_terminal_text(str(error))}",
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
