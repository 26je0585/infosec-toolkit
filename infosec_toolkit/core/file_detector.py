from __future__ import annotations

import codecs
import zipfile
from pathlib import Path


class FileDetector:
    """Identify supported file formats from their content, not their names."""

    SIGNATURES = {
        "png": (b"\x89PNG\r\n\x1a\n", 0),
        "bmp": (b"BM", 0),
        "pdf": (b"%PDF-", 0),
        "zip": (b"PK\x03\x04", 0),
    }

    DOCX_MAIN_CONTENT_TYPE = "wordprocessingml.document.main+xml"

    # Limits used while checking a ZIP package for DOCX structure.
    MAX_DOCX_ENTRIES = 10_000
    MAX_CONTENT_TYPES_SIZE = 1 * 1024 * 1024

    @staticmethod
    def is_docx_package(file_path: Path) -> bool:
        """Check whether a ZIP file has the basic structure of a DOCX file.

        The content-types XML entry is size-limited before it is read.
        """

        if not zipfile.is_zipfile(file_path):
            return False

        try:
            with zipfile.ZipFile(file_path, "r") as archive:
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

        for character in decoded:
            if character == "\x00":
                return False

            if ord(character) < 32 and character not in "\t\n\r\f":
                return False

        return True

    def detect(self, file_path: Path) -> str:
        """Return png, bmp, pdf, wav, docx, zip or txt from file contents."""

        if not file_path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")

        if not file_path.is_file():
            raise ValueError("The supplied path is not a file.")

        with file_path.open("rb") as file:
            header = file.read(16)

        # WAV starts with RIFF and contains WAVE at byte position 8.
        if header[:4] == b"RIFF" and header[8:12] == b"WAVE":
            return "wav"

        for file_format, (signature, offset) in self.SIGNATURES.items():
            if header[offset:offset + len(signature)] == signature:

                if file_format == "zip" and self.is_docx_package(file_path):
                    return "docx"

                return file_format

        if self.looks_like_text(file_path):
            return "txt"

        raise ValueError("Unsupported or unrecognized file format.")