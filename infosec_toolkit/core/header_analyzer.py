
from pathlib import Path
from typing import Any

from .file_detector import FileDetector


class HeaderAnalyzer:
    """Inspect file headers and check for data after container endings."""

    @staticmethod
    def _signature_matches(header: bytes, file_format: str) -> bool:
        """Check whether the header matches the detected format."""

        if file_format == "wav":
            return (
                header[:4] == b"RIFF"
                and header[8:12] == b"WAVE"
            )

        signature, offset = FileDetector.SIGNATURES[file_format]

        return (
            header[offset:offset + len(signature)] == signature
        )

    @staticmethod
    def _not_checked(note: str) -> dict[str, Any]:
        """Return a result when an appended-data check is unavailable."""

        return {
            "checked": False,
            "detected": None,
            "appended_bytes": None,
            "note": note,
        }

    def _check_png_end(self, file_path: Path) -> dict[str, Any]:
        """Look for the PNG IEND chunk and check for bytes after it."""

        file_size = file_path.stat().st_size
        png_signature = b"\x89PNG\r\n\x1a\n"

        with file_path.open("rb") as file:
            if file.read(8) != png_signature:
                return self._not_checked(
                    "The PNG signature is invalid."
                )

            while file.tell() < file_size:
                # Every PNG chunk starts with 4 length bytes
                # followed by 4 chunk-type bytes.
                chunk_header = file.read(8)

                if len(chunk_header) != 8:
                    return self._not_checked(
                        "A complete PNG chunk header was not found."
                    )

                chunk_length = int.from_bytes(
                    chunk_header[:4],
                    byteorder="big",
                )

                chunk_type = chunk_header[4:8]

                # Each chunk also has 4 CRC bytes after its data.
                remaining_bytes = file_size - file.tell()

                if chunk_length + 4 > remaining_bytes:
                    return self._not_checked(
                        "A PNG chunk extends beyond the file."
                    )

                file.seek(chunk_length + 4, 1)

                if chunk_type == b"IEND":
                    trailing_bytes = file_size - file.tell()

                    return {
                        "checked": True,
                        "detected": trailing_bytes > 0,
                        "appended_bytes": trailing_bytes,
                        "method": "PNG IEND chunk",
                        "note": (
                            "Bytes were found after the PNG end chunk."
                            if trailing_bytes > 0
                            else "No bytes were found after the PNG end chunk."
                        ),
                    }

        return {
            "checked": True,
            "detected": None,
            "appended_bytes": None,
            "method": "PNG IEND chunk",
            "note": "The PNG end chunk was not found.",
        }

    def _check_declared_size(
        self,
        file_path: Path,
        file_format: str,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Compare the container's declared size with actual file size."""

        file_size = file_path.stat().st_size

        if file_format == "bmp":
            size_field_offset = 2
            size_adjustment = 0
            method = "BMP declared file-size field"

        elif file_format == "wav":
            size_field_offset = 4
            size_adjustment = 8
            method = "WAV RIFF size field"

        else:
            raise ValueError("Unsupported format for size checking.")

        with file_path.open("rb") as file:
            file.seek(size_field_offset)
            size_bytes = file.read(4)

        if len(size_bytes) != 4:
            size_result = {
                "checked": False,
                "note": "The file-size field is incomplete.",
            }

            return (
                size_result,
                self._not_checked(
                    "The container size could not be read."
                ),
            )

        stored_size = int.from_bytes(
            size_bytes,
            byteorder="little",
        )

        if stored_size == 0:
            size_result = {
                "checked": False,
                "note": "The declared size is zero.",
            }

            return (
                size_result,
                self._not_checked(
                    "The container size is unavailable."
                ),
            )

        declared_size = stored_size + size_adjustment

        if declared_size == file_size:
            status = "matches"
            appended_bytes = 0

        elif declared_size < file_size:
            status = "extra_bytes_after_declared_container"
            appended_bytes = file_size - declared_size

        else:
            status = "declared_size_exceeds_actual_file"
            appended_bytes = 0

        size_result = {
            "checked": True,
            "declared_size_bytes": declared_size,
            "actual_file_size_bytes": file_size,
            "status": status,
        }

        appended_result = {
            "checked": True,
            "detected": declared_size < file_size,
            "appended_bytes": appended_bytes,
            "method": method,
            "note": (
                "The actual file is larger than its declared container size."
                if declared_size < file_size
                else (
                    "The declared container size matches the file size."
                    if declared_size == file_size
                    else "The declared container size exceeds the actual file size."
                )
            ),
        }

        return size_result, appended_result

    def analyze(
        self,
        file_path: Path,
        file_format: str,
    ) -> dict[str, Any]:
        """Inspect the header and perform available size checks."""

        if not file_path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")

        if not file_path.is_file():
            raise ValueError("The supplied path is not a file.")

        file_format = file_format.lower()

        supported_formats = set(FileDetector.SIGNATURES)
        supported_formats.add("wav")

        if file_format not in supported_formats:
            raise ValueError("Unsupported file format for header analysis.")

        with file_path.open("rb") as file:
            header = file.read(16)

        signature_matches = self._signature_matches(
            header,
            file_format,
        )

        if not signature_matches:
            raise ValueError(
                "The file header does not match the supplied file format."
            )

        file_size = file_path.stat().st_size

        if file_format == "png":
            container_size_check = {
                "checked": False,
                "note": "PNG uses an end chunk rather than a declared file-size field.",
            }

            appended_data = self._check_png_end(file_path)

        elif file_format in {"bmp", "wav"}:
            (
                container_size_check,
                appended_data,
            ) = self._check_declared_size(
                file_path,
                file_format,
            )

        else:
            container_size_check = {
                "checked": False,
                "note": "A container-size check is not implemented for this format yet.",
            }

            appended_data = self._not_checked(
                "An end-of-container check is not implemented for this format yet."
            )

        ascii_preview = "".join(
            chr(byte) if 32 <= byte <= 126 else "."
            for byte in header
        )

        return {
            "file_name": file_path.name,
            "format": file_format,
            "file_size_bytes": file_size,
            "header": {
                "first_16_bytes_hex": header.hex(" "),
                "ascii_preview": ascii_preview,
                "signature_matches": signature_matches,
            },
            "container_size_check": container_size_check,
            "appended_data": appended_data,
        }
