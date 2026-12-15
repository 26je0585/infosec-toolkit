
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any


class ExifToolAnalyzer:
    """Read image metadata using the optional ExifTool application."""

    def analyze(self, file_path: Path) -> dict[str, Any]:
        """Run ExifTool and return privacy-filtered metadata."""

        if not file_path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")

        if not file_path.is_file():
            raise ValueError("The supplied path is not a file.")

        executable = shutil.which("exiftool")

        if executable is None:
            return {
                "tool": "ExifTool",
                "available": False,
                "status": "not_installed",
                "metadata": {},
                "message": (
                    "ExifTool is not installed or is not available on PATH."
                ),
            }

        command = [
            executable,
            "-json",
            "-G1",
            "-a",
            "-s",
            "--GPS:all",
            "--MakerNotes:all",
            str(file_path),
        ]

        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )

        except subprocess.TimeoutExpired:
            return {
                "tool": "ExifTool",
                "available": True,
                "status": "timeout",
                "metadata": {},
                "message": "ExifTool did not finish within 15 seconds.",
            }

        except OSError:
            return {
                "tool": "ExifTool",
                "available": True,
                "status": "error",
                "metadata": {},
                "message": "ExifTool could not be started.",
            }

        if result.returncode != 0:
            return {
                "tool": "ExifTool",
                "available": True,
                "status": "failed",
                "metadata": {},
                "message": (
                    result.stderr.strip()
                    or "ExifTool returned an error."
                ),
            }

        try:
            output = json.loads(result.stdout)

        except json.JSONDecodeError:
            return {
                "tool": "ExifTool",
                "available": True,
                "status": "invalid_output",
                "metadata": {},
                "message": "ExifTool did not return valid JSON.",
            }

        if not isinstance(output, list) or not output:
            return {
                "tool": "ExifTool",
                "available": True,
                "status": "invalid_output",
                "metadata": {},
                "message": "ExifTool returned an unexpected result.",
            }

        raw_metadata = output[0]

        if not isinstance(raw_metadata, dict):
            return {
                "tool": "ExifTool",
                "available": True,
                "status": "invalid_output",
                "metadata": {},
                "message": "ExifTool metadata was not an object.",
            }

        # Apply a second privacy filter to the returned metadata.
        safe_metadata = {
            key: value
            for key, value in raw_metadata.items()
            if "gps" not in key.lower()
            and "makernote" not in key.lower()
        }

        return {
            "tool": "ExifTool",
            "available": True,
            "status": "completed",
            "metadata": safe_metadata,
            "message": "Metadata analysis completed successfully.",
        }
