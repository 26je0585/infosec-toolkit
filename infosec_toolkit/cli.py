
import argparse
import json
from pathlib import Path

from .core.exiftool_analyzer import ExifToolAnalyzer
from .core.file_detector import FileDetector
from .core.header_analyzer import HeaderAnalyzer
from .core.plugin_manager import PluginManager


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Multi-Format Steganography and Digital Forensics Toolkit"
    )

    parser.add_argument(
        "file",
        type=Path,
        help="Path of the image to analyze",
    )

    parser.add_argument(
        "--report",
        type=Path,
        help="Optional path to save the JSON analysis report",
    )

    args = parser.parse_args()

    detector = FileDetector()
    header_analyzer = HeaderAnalyzer()
    exiftool_analyzer = ExifToolAnalyzer()
    manager = PluginManager()

    try:
        detected_format = detector.detect(args.file)

        print(f"\nDetected format: {detected_format.upper()}")

        header_findings = header_analyzer.analyze(
            args.file,
            detected_format,
        )

        print("\nHeader analysis:")
        print(json.dumps(header_findings, indent=2, ensure_ascii=False))

        manager.discover_plugins()

        print(
            "\nSupported plugin formats:",
            ", ".join(manager.get_supported_formats()) or "None",
        )

        plugin = manager.get_plugin(detected_format)

        print(f"Selected plugin: {plugin.name}")

        findings = plugin.analyze(args.file)

        # Include the existing header analysis.
        findings["header_analysis"] = header_findings

        # Include optional external metadata analysis.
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

        print("\nImage analysis report:")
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

    except (FileNotFoundError, ValueError, ImportError, OSError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
