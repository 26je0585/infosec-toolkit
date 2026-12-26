from pathlib import Path
from typing import Any

from .file_detector import FileDetector
from .signature_scanner import EmbeddedSignatureScanner


class HeaderAnalyzer:
    """Inspect file signatures and selected container-end indicators."""

    @staticmethod
    def _signature_matches(header: bytes, file_format: str, file_path: Path) -> bool:
        if file_format == "wav":
            return header[:4] == b"RIFF" and header[8:12] == b"WAVE"
        if file_format == "docx":
            return FileDetector.is_docx_package(file_path)
        if file_format == "txt":
            return FileDetector.looks_like_text(file_path)
        signature, offset = FileDetector.SIGNATURES[file_format]
        return header[offset:offset + len(signature)] == signature

    @staticmethod
    def _not_checked(note: str) -> dict[str, Any]:
        return {
            "checked": False,
            "detected": None,
            "appended_bytes": None,
            "note": note,
        }

    def _check_png_end(self, file_path: Path) -> dict[str, Any]:
        file_size = file_path.stat().st_size
        png_signature = b"\x89PNG\r\n\x1a\n"
        with file_path.open("rb") as file:
            if file.read(8) != png_signature:
                return self._not_checked("The PNG signature is invalid.")
            while file.tell() < file_size:
                chunk_header = file.read(8)
                if len(chunk_header) != 8:
                    return self._not_checked("A complete PNG chunk header was not found.")
                chunk_length = int.from_bytes(chunk_header[:4], "big")
                chunk_type = chunk_header[4:8]
                remaining_bytes = file_size - file.tell()
                if chunk_length + 4 > remaining_bytes:
                    return self._not_checked("A PNG chunk extends beyond the file.")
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
        self, file_path: Path, file_format: str
    ) -> tuple[dict[str, Any], dict[str, Any]]:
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
            return (
                {"checked": False, "note": "The file-size field is incomplete."},
                self._not_checked("The container size could not be read."),
            )

        stored_size = int.from_bytes(size_bytes, "little")
        if stored_size == 0:
            return (
                {"checked": False, "note": "The declared size is zero."},
                self._not_checked("The container size is unavailable."),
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


    def _check_pdf_end(self, file_path: Path) -> dict[str, Any]:
        file_size = file_path.stat().st_size
        tail_size = min(file_size, 1024 * 1024)
        with file_path.open("rb") as stream:
            stream.seek(file_size - tail_size)
            tail = stream.read(tail_size)
        marker = b"%%EOF"
        position = tail.rfind(marker)
        if position < 0:
            return {
                "checked": True,
                "detected": None,
                "appended_bytes": None,
                "method": "PDF %%EOF marker",
                "note": "No EOF marker was found in the final 1 MiB; file may be truncated or unusual.",
            }
        after_marker = tail[position + len(marker):]
        trailing = len(after_marker.rstrip(b"\x00\t\n\r\f "))
        if trailing:
            # Count bytes following the last non-whitespace byte, not whitespace padding.
            last_data = len(after_marker.rstrip(b"\x00\t\n\r\f "))
            appended_bytes = last_data
        else:
            appended_bytes = 0
        return {
            "checked": True,
            "detected": appended_bytes > 0,
            "appended_bytes": appended_bytes,
            "method": "PDF %%EOF marker",
            "note": "Non-whitespace bytes follow the final PDF EOF marker." if appended_bytes else "No non-whitespace bytes follow the final PDF EOF marker.",
        }

    def _check_docx_zip_end(self, file_path: Path) -> dict[str, Any]:
        file_size = file_path.stat().st_size
        tail_size = min(file_size, 65_557)
        with file_path.open("rb") as stream:
            stream.seek(file_size - tail_size)
            tail = stream.read(tail_size)
        eocd_signature = b"PK\x05\x06"
        position = tail.rfind(eocd_signature)
        if position < 0 or position + 22 > len(tail):
            return {
                "checked": False,
                "detected": None,
                "appended_bytes": None,
                "method": "ZIP end-of-central-directory record",
                "note": "Could not locate a complete ZIP end record.",
            }
        comment_length = int.from_bytes(tail[position + 20:position + 22], "little")
        expected_end = position + 22 + comment_length
        if expected_end > len(tail):
            return {
                "checked": False,
                "detected": None,
                "appended_bytes": None,
                "method": "ZIP end-of-central-directory record",
                "note": "ZIP end record comment is truncated.",
            }
        appended = len(tail) - expected_end
        return {
            "checked": True,
            "detected": appended > 0,
            "appended_bytes": appended,
            "method": "ZIP end-of-central-directory record",
            "note": "Bytes follow the ZIP end record." if appended else "No bytes follow the ZIP end record.",
        }

    def analyze(self, file_path: Path, file_format: str) -> dict[str, Any]:
        if not file_path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")
        if not file_path.is_file():
            raise ValueError("The supplied path is not a file.")

        file_format = file_format.lower().lstrip(".")
        supported_formats = set(FileDetector.SIGNATURES) | {
            "wav", "txt", "docx"
        }
        with file_path.open("rb") as file:
            header = file.read(32)
        file_size = file_path.stat().st_size

        if file_format not in supported_formats:
            # Generic fallback for formats introduced by third-party plugins.
            # Their plugin performs format identification; the core still
            # reports the raw header without requiring a FileDetector change.
            ascii_preview = "".join(
                chr(byte) if 32 <= byte <= 126 else "." for byte in header
            )
            return {
                "file_name": file_path.name,
                "format": file_format,
                "file_size_bytes": file_size,
                "header": {
                    "first_32_bytes_hex": header.hex(" "),
                    "ascii_preview": ascii_preview,
                    "signature_matches": None,
                    "validation_note": "Format was identified by its registered plugin.",
                },
                "container_size_check": {
                    "checked": False,
                    "note": "No built-in container parser is registered for this plugin format.",
                },
                "appended_data": self._not_checked(
                    "The plugin format does not provide a built-in end-marker check."
                ),
                "embedded_signature_scan": EmbeddedSignatureScanner.scan(file_path, file_format),
            }

        signature_matches = self._signature_matches(header, file_format, file_path)
        if not signature_matches:
            raise ValueError(
                "The file header does not match the supplied file format."
            )

        if file_format == "png":
            container_size_check = {
                "checked": False,
                "note": "PNG uses an end chunk rather than a declared file-size field.",
            }
            appended_data = self._check_png_end(file_path)
        elif file_format in {"bmp", "wav"}:
            container_size_check, appended_data = self._check_declared_size(
                file_path, file_format
            )
        elif file_format == "pdf":
            container_size_check = {
                "checked": False,
                "note": "PDF files use cross-reference structures rather than one fixed container-size field.",
            }
            appended_data = self._check_pdf_end(file_path)
        elif file_format == "docx":
            container_size_check = {
                "checked": False,
                "note": "DOCX is a ZIP-based package; ZIP end-record inspection is used instead.",
            }
            appended_data = self._check_docx_zip_end(file_path)
        else:
            container_size_check = {
                "checked": False,
                "note": "Plain text has no standard container-size field.",
            }
            appended_data = self._not_checked(
                "Appended-data detection is not meaningful for ordinary plain text."
            )

        ascii_preview = "".join(
            chr(byte) if 32 <= byte <= 126 else "." for byte in header
        )
        return {
            "file_name": file_path.name,
            "format": file_format,
            "file_size_bytes": file_size,
            "header": {
                "first_32_bytes_hex": header.hex(" "),
                "ascii_preview": ascii_preview,
                "signature_matches": signature_matches,
            },
            "container_size_check": container_size_check,
            "appended_data": appended_data,
            "embedded_signature_scan": EmbeddedSignatureScanner.scan(file_path, file_format),
        }
