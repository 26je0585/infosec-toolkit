from __future__ import annotations

import codecs
import zipfile
from contextlib import contextmanager
from typing import Iterator
from pathlib import Path


class _BoundedReader:
    """Read-only file wrapper that presents a ZIP's logical end-of-archive."""

    def __init__(self, stream, logical_end: int) -> None:
        self._stream = stream
        self._logical_end = logical_end

    def seek(self, offset: int, whence: int = 0) -> int:
        if whence == 2:
            target = self._logical_end + offset
        elif whence == 1:
            target = self._stream.tell() + offset
        else:
            target = offset
        target = max(0, min(target, self._logical_end))
        self._stream.seek(target)
        return target

    def tell(self) -> int:
        return self._stream.tell()

    def read(self, size: int = -1) -> bytes:
        remaining = max(0, self._logical_end - self._stream.tell())
        if size < 0 or size > remaining:
            size = remaining
        return self._stream.read(size)

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def close(self) -> None:
        # The outer context owns the underlying stream.
        return None


class FileDetector:
    """Identify supported file formats from their content, not their names."""

    SIGNATURES = {
        "png": (b"\x89PNG\r\n\x1a\n", 0),
        "bmp": (b"BM", 0),
        "pdf": (b"%PDF-", 0),
        "jpeg": (b"\xff\xd8\xff", 0),
        "zip": (b"PK\x03\x04", 0),
    }

    DOCX_MAIN_CONTENT_TYPE = "wordprocessingml.document.main+xml"

    # Limits used while checking a ZIP package for DOCX structure.
    MAX_DOCX_ENTRIES = 10_000
    MAX_CONTENT_TYPES_SIZE = 1 * 1024 * 1024

    @staticmethod
    def find_zip_logical_end(file_path: Path) -> int | None:
        """Find a valid ZIP EOCD even when a file has large trailing data."""
        file_size = file_path.stat().st_size
        signature = b"PK\x05\x06"
        overlap = 3
        chunk_size = 1024 * 1024
        cursor = file_size
        with file_path.open("rb") as stream:
            carry = b""
            while cursor > 0:
                start = max(0, cursor - chunk_size)
                stream.seek(start)
                block = stream.read(cursor - start) + carry
                search_from = len(block)
                while True:
                    position = block.rfind(signature, 0, search_from)
                    if position < 0:
                        break
                    absolute = start + position
                    if absolute + 22 <= file_size:
                        stream.seek(absolute)
                        record = stream.read(22)
                        if len(record) == 22:
                            disk = int.from_bytes(record[4:6], "little")
                            cd_disk = int.from_bytes(record[6:8], "little")
                            entries_on_disk = int.from_bytes(record[8:10], "little")
                            total_entries = int.from_bytes(record[10:12], "little")
                            cd_size = int.from_bytes(record[12:16], "little")
                            cd_offset = int.from_bytes(record[16:20], "little")
                            comment_length = int.from_bytes(record[20:22], "little")
                            expected_end = absolute + 22 + comment_length
                            if (
                                disk == 0 and cd_disk == 0
                                and entries_on_disk == total_entries
                                and expected_end <= file_size
                                and cd_size <= absolute
                                and cd_offset <= absolute
                            ):
                                return expected_end
                    search_from = position
                if start == 0:
                    break
                carry = block[:overlap]
                cursor = start
        return None

    @staticmethod
    @contextmanager
    def open_zip_package(file_path: Path) -> Iterator[zipfile.ZipFile]:
        """Open the valid ZIP portion of a file, excluding appended bytes."""
        logical_end = FileDetector.find_zip_logical_end(file_path)
        if logical_end is None:
            raise zipfile.BadZipFile("ZIP end-of-central-directory record was not found.")
        with Path(file_path).open("rb") as stream:
            bounded = _BoundedReader(stream, logical_end)
            with zipfile.ZipFile(bounded, "r") as archive:
                yield archive

    @staticmethod
    def is_zip_package(file_path: Path) -> bool:
        try:
            with FileDetector.open_zip_package(file_path) as archive:
                archive.infolist()
            return True
        except (OSError, zipfile.BadZipFile, RuntimeError, ValueError):
            return False

    @staticmethod
    def is_docx_package(file_path: Path) -> bool:
        """Check whether a ZIP file has the basic structure of a DOCX file.

        The content-types XML entry is size-limited before it is read.
        """

        if not FileDetector.is_zip_package(file_path):
            return False

        try:
            with FileDetector.open_zip_package(file_path) as archive:
                entries = archive.infolist()

                if len(entries) > FileDetector.MAX_DOCX_ENTRIES:
                    return False

                entry_names = {item.filename for item in entries}

                required_entries = {
                    "[Content_Types].xml",
                    "word/document.xml",
                }

                if not required_entries.issubset(entry_names):
                    return False

                content_types_info = archive.getinfo("[Content_Types].xml")

                if (
                    content_types_info.file_size
                    > FileDetector.MAX_CONTENT_TYPES_SIZE
                ):
                    return False

                # Read at most one byte beyond the limit.
                with archive.open(content_types_info, "r") as content_file:
                    content_types = content_file.read(
                        FileDetector.MAX_CONTENT_TYPES_SIZE + 1
                    )

                if len(content_types) > FileDetector.MAX_CONTENT_TYPES_SIZE:
                    return False

                expected_type = (
                    FileDetector.DOCX_MAIN_CONTENT_TYPE.encode("ascii")
                )

                return expected_type in content_types

        except (
            OSError,
            zipfile.BadZipFile,
            KeyError,
            RuntimeError,
        ):
            return False

    @staticmethod
    def is_bmp_file(file_path: Path) -> bool:
        """Validate enough of a BMP header to avoid treating ordinary ``BM`` text as BMP."""
        try:
            with file_path.open("rb") as stream:
                header = stream.read(54)
            if len(header) < 26 or header[:2] != b"BM":
                return False
            declared_size = int.from_bytes(header[2:6], "little")
            pixel_offset = int.from_bytes(header[10:14], "little")
            dib_size = int.from_bytes(header[14:18], "little")
            if dib_size not in {12, 40, 52, 56, 64, 108, 124}:
                return False
            actual_size = file_path.stat().st_size
            if declared_size < 26 or declared_size > actual_size:
                return False
            if pixel_offset < 14 + dib_size or pixel_offset > declared_size:
                return False
            if dib_size >= 40:
                width = int.from_bytes(header[18:22], "little", signed=True)
                height = int.from_bytes(header[22:26], "little", signed=True)
                planes = int.from_bytes(header[26:28], "little") if len(header) >= 28 else 0
                bit_count = int.from_bytes(header[28:30], "little") if len(header) >= 30 else 0
                if width <= 0 or height == 0 or planes != 1:
                    return False
                if bit_count not in {1, 4, 8, 16, 24, 32}:
                    return False
            return True
        except (OSError, ValueError):
            return False

    @staticmethod
    def looks_like_text(file_path: Path) -> bool:
        """Return True for a UTF-8 or BOM-marked UTF-16 text sample."""

        try:
            with file_path.open("rb") as file:
                sample = file.read(8192)
        except OSError:
            return False

        if not sample:
            return True

        if sample.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
            decoder = codecs.getincrementaldecoder("utf-16")("strict")
        elif sample.startswith(codecs.BOM_UTF8):
            decoder = codecs.getincrementaldecoder("utf-8-sig")("strict")
        else:
            decoder = codecs.getincrementaldecoder("utf-8")("strict")

        try:
            decoded = decoder.decode(sample, final=False)
        except UnicodeDecodeError:
            return False

        # Text can legitimately contain forensic control indicators such as
        # ESC or an isolated NUL. Keep those bytes visible to the document
        # analyser, but reject binary-looking samples with a high control rate.
        controls = sum(
            1 for character in decoded
            if ord(character) < 32 and character not in "\t\n\r\f"
        )
        allowed_controls = max(4, int(len(decoded) * 0.005))
        if controls > allowed_controls:
            return False

        return True

    def detect(self, file_path: Path) -> str:
        """Return a supported format based on validated file content."""

        if not file_path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")

        if not file_path.is_file():
            raise ValueError("The supplied path is not a file.")

        with file_path.open("rb") as file:
            header = file.read(16)

        if header[:4] == b"RIFF" and header[8:12] == b"WAVE":
            return "wav"
        if header[:4] == b"RIFF" and header[8:12] == b"AVI ":
            return "avi"
        if len(header) >= 12 and header[4:8] == b"ftyp":
            return "mov" if header[8:12] == b"qt  " else "mp4"
        if header.startswith(b"\x1aE\xdf\xa3"):
            with file_path.open("rb") as file:
                ebml_prefix = file.read(64 * 1024)
            if b"webm" in ebml_prefix.lower():
                return "webm"
            return "mkv"

        if header.startswith(b"\x89PNG\r\n\x1a\n"):
            return "png"
        if header.startswith(b"%PDF-"):
            return "pdf"
        if header.startswith(b"\xff\xd8\xff"):
            return "jpeg"
        if header.startswith(b"BM") and self.is_bmp_file(file_path):
            return "bmp"
        if header.startswith(b"PK") and self.is_zip_package(file_path):
            return "docx" if self.is_docx_package(file_path) else "zip"

        # A text file may legitimately begin with BM or PK. Signature prefixes
        # alone are not enough to classify it as a binary format.
        if self.looks_like_text(file_path):
            return "txt"

        raise ValueError("Unsupported or unrecognized file format.")
