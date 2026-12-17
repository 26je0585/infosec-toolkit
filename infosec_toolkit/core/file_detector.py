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

    @staticmethod
    def is_docx_package(file_path: Path) -> bool:
        """Check the required package entries and DOCX main content type."""
        if not zipfile.is_zipfile(file_path):
            return False
        try:
            with zipfile.ZipFile(file_path, "r") as archive:
                names = set(archive.namelist())
                if not {"[Content_Types].xml", "word/document.xml"}.issubset(names):
                    return False
                content_types = archive.read("[Content_Types].xml")
                return FileDetector.DOCX_MAIN_CONTENT_TYPE.encode("ascii") in content_types
        except (OSError, zipfile.BadZipFile, KeyError):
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
        """Return png, bmp, pdf, wav, docx, zip or txt based on file bytes."""
        if not file_path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")
        if not file_path.is_file():
            raise ValueError("The supplied path is not a file.")

        with file_path.open("rb") as file:
            header = file.read(16)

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
