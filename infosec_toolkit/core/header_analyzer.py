from pathlib import Path
from typing import Any

from .file_detector import FileDetector
from .media_containers import WALKERS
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

    @staticmethod
    def _read_printable_tail(file_path: Path, offset: int, limit: int = 512) -> str | None:
        """Return a short UTF-8 printable tail, never an unbounded/binary dump."""
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            return None
        size = file_path.stat().st_size - offset
        if size <= 0 or size > limit:
            return None
        with file_path.open("rb") as stream:
            stream.seek(offset)
            raw = stream.read(size)
        if len(raw) != size:
            return None
        try:
            value = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None
        if not value or any(not (character.isprintable() or character in "\r\n\t") for character in value):
            return None
        value = value.strip()
        return value or None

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
                        "offset_bytes": file.tell(),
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
            "offset_bytes": declared_size if declared_size < file_size else None,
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


    @staticmethod
    def _count_non_whitespace_tail(file_path: Path, start_offset: int) -> int:
        """Count through the last non-whitespace byte after a container marker."""
        last_data_end = start_offset
        with file_path.open("rb") as stream:
            stream.seek(start_offset)
            absolute = start_offset
            while True:
                block = stream.read(64 * 1024)
                if not block:
                    break
                for index in range(len(block) - 1, -1, -1):
                    if block[index] not in b"\x00\t\n\r\x0c ":
                        last_data_end = absolute + index + 1
                        break
                else:
                    absolute += len(block)
                    continue
                absolute += len(block)
        return max(0, last_data_end - start_offset)

    def _find_last_marker(self, file_path: Path, marker: bytes) -> int | None:
        file_size = file_path.stat().st_size
        chunk_size = 1024 * 1024
        overlap = len(marker) - 1
        cursor = file_size
        carry = b""
        with file_path.open("rb") as stream:
            while cursor > 0:
                start = max(0, cursor - chunk_size)
                stream.seek(start)
                block = stream.read(cursor - start) + carry
                position = block.rfind(marker)
                if position >= 0:
                    return start + position
                if start == 0:
                    break
                carry = block[:overlap]
                cursor = start
        return None

    def _check_pdf_end(self, file_path: Path) -> dict[str, Any]:
        # A valid ZIP tail is more specific than a generic non-whitespace tail.
        # Report its full byte length, including EOCD's zero-valued comment size.
        # An attached ZIP/DOCX sits inside a PDF object, so the document's
        # %%EOF follows it. A ZIP is appended only when no %%EOF follows its end.
        appended_zip = FileDetector.find_appended_zip_bounds(file_path)
        last_eof = self._find_last_marker(file_path, b"%%EOF")
        if appended_zip is not None and (last_eof is None or last_eof < appended_zip[1]):
            start, _end = appended_zip
            appended_bytes = file_path.stat().st_size - start
            return {
                "checked": True,
                "detected": True,
                "appended_bytes": appended_bytes,
                "offset_bytes": start,
                "method": "Validated ZIP archive appended after PDF content",
                "note": "A structurally valid ZIP archive follows the PDF content.",
            }
        marker = b"%%EOF"
        position = self._find_last_marker(file_path, marker)
        if position is None:
            return {
                "checked": True,
                "detected": None,
                "appended_bytes": None,
                "method": "PDF %%EOF marker (whole-file reverse scan)",
                "note": "No EOF marker was found; the file may be truncated or unusual.",
            }
        appended = self._count_non_whitespace_tail(file_path, position + len(marker))
        return {
            "checked": True,
            "detected": appended > 0,
            "appended_bytes": appended,
            "offset_bytes": position + len(marker),
            "method": "PDF %%EOF marker (whole-file reverse scan)",
            "note": "Non-whitespace bytes follow the final PDF EOF marker." if appended else "No non-whitespace bytes follow the final PDF EOF marker.",
        }

    def _check_jpeg_end(self, file_path: Path) -> dict[str, Any]:
        marker = b"\xff\xd9"
        position = self._find_last_marker(file_path, marker)
        if position is None:
            return {
                "checked": True, "detected": None, "appended_bytes": None,
                "method": "JPEG EOI marker", "note": "No JPEG end-of-image marker was found.",
            }
        appended = self._count_non_whitespace_tail(file_path, position + len(marker))
        return {
            "checked": True,
            "detected": appended > 0,
            "appended_bytes": appended,
            "offset_bytes": position + len(marker),
            "method": "JPEG EOI marker (whole-file reverse scan)",
            "note": "Non-whitespace bytes follow the final JPEG EOI marker." if appended else "No non-whitespace bytes follow the JPEG EOI marker.",
        }

    def _check_docx_zip_end(self, file_path: Path) -> dict[str, Any]:
        logical_end = FileDetector.find_zip_logical_end(file_path)
        if logical_end is None:
            return {
                "checked": False,
                "detected": None,
                "appended_bytes": None,
                "method": "Leading ZIP package end-of-central-directory record",
                "note": "Could not locate the leading ZIP package end record.",
            }
        file_size = file_path.stat().st_size
        appended = max(0, file_size - logical_end)
        return {
            "checked": True,
            "detected": appended > 0,
            "appended_bytes": appended,
            "offset_bytes": logical_end,
            "method": "Leading ZIP package end-of-central-directory record",
            "note": "Bytes follow the ZIP end record." if appended else "No bytes follow the ZIP end record.",
        }

    def _check_walked_end(self, file_path: Path, file_format: str) -> dict[str, Any]:
        method, walker = WALKERS[file_format]
        structure = walker(file_path)
        end = structure["logical_end"]
        if end is None:
            return {**self._not_checked(" ".join(structure["warnings"])), "method": method}
        # Zero or whitespace padding is not treated as hidden content.
        found = self._count_non_whitespace_tail(file_path, end) > 0
        tail = file_path.stat().st_size - end if found else 0
        return {
            "checked": True,
            "detected": found,
            "appended_bytes": tail,
            "offset_bytes": end,
            "method": method,
            "note": "Unclaimed bytes follow the end of the container." if found else "No data follows the end of the container.",
        }

    def _check_text_end(self, file_path: Path) -> dict[str, Any]:
        size = file_path.stat().st_size
        bounds = FileDetector.find_appended_zip_bounds(file_path)
        if bounds is not None:
            start, end = bounds
            extra = size - end
            return {
                "checked": True, "detected": True, "appended_bytes": size - start, "offset_bytes": start,
                "method": "Validated ZIP archive appended after text",
                "note": "A valid ZIP archive follows the text." + (f" {extra} unclaimed bytes follow the archive." if extra else ""),
            }
        end_record = self._find_last_marker(file_path, b"PK\x05\x06")
        logical_end = FileDetector.find_zip_logical_end(file_path) if end_record is not None else None
        if logical_end is not None and logical_end < size:
            return {
                "checked": True, "detected": True, "appended_bytes": size - logical_end, "offset_bytes": logical_end,
                "method": "ZIP end record inside text",
                "note": "ZIP data is embedded in the text and unclaimed bytes follow it.",
            }
        return self._not_checked(
            "Plain text has no end marker, so appended text cannot be told apart from content."
        )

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
                "appended_data": (
                    self._check_walked_end(file_path, file_format)
                    if file_format in WALKERS
                    else self._not_checked("The plugin format does not provide a built-in end-marker check.")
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
        elif file_format == "jpeg":
            container_size_check = {
                "checked": False,
                "note": "JPEG is a marker-based image stream without one fixed container-size field.",
            }
            appended_data = self._check_jpeg_end(file_path)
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
        elif file_format == "zip":
            container_size_check = {
                "checked": False,
                "note": "ZIP has no file-size field; the end-of-central-directory record is used instead.",
            }
            appended_data = self._check_docx_zip_end(file_path)
        elif file_format in WALKERS:
            container_size_check = {"checked": False, "note": "The container structure is walked instead."}
            appended_data = self._check_walked_end(file_path, file_format)
        else:
            container_size_check = {
                "checked": False,
                "note": "Plain text has no standard container-size field.",
            }
            appended_data = self._check_text_end(file_path)

        if isinstance(appended_data, dict) and appended_data.get("detected") is True:
            appended_offset = appended_data.get("offset_bytes")
            if isinstance(appended_offset, int) and not isinstance(appended_offset, bool):
                text_preview = self._read_printable_tail(file_path, appended_offset)
                if text_preview is not None:
                    appended_data["text_preview"] = text_preview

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
