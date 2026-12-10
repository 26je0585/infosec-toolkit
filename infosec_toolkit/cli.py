
import argparse
from pathlib import Path

from .core.file_detector import FileDetector
from .core.plugin_manager import PluginManager


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Multi-Format Steganography and Digital Forensics Toolkit"
    )

    parser.add_argument(
        "file",
        type=Path,
        help="Path of the file to identify and analyze",
    )

    args = parser.parse_args()

    detector = FileDetector()
    manager = PluginManager()

    try:
        detected_format = detector.detect(args.file)

        print(f"\nDetected format: {detected_format.upper()}")

        manager.discover_plugins()

        print(
            "Supported plugin formats:",
            ", ".join(manager.get_supported_formats()) or "None",
        )

        plugin = manager.get_plugin(detected_format)

        print(f"Selected plugin: {plugin.name}")

    except (FileNotFoundError, ValueError, ImportError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
