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
    def has_leading_zip_signature(file_path: Path) -> bool:
        """Return True only when the file itself begins with a ZIP signature.

        ``is_zip_package`` deliberately finds a ZIP archive anywhere in a
        carrier so appended archives can be inspected. Format dispatch must
        use this stricter predicate: otherwise a valid ZIP appended to a PNG,
        WAV, JPEG or video file makes two unrelated plugins claim the carrier.
        """
        try:
            with Path(file_path).open("rb") as stream:
                header = stream.read(4)
            return header in {b"PK\x03\x04", b"PK\x05\x06"}
        except OSError:
            return False

    @staticmethod
    def _zip_eocd_candidates(file_path: Path) -> list[int]:
        """Return bounded, structurally plausible ZIP logical-end offsets.

        More than one valid EOCD can exist when a ZIP is appended to another
        ZIP-based package (notably DOCX). Keep the candidates so callers can
        select the archive whose local members begin at the actual file start.
        """
        file_path = Path(file_path)
        file_size = file_path.stat().st_size
        signature = b"PK\x05\x06"
        overlap = len(signature) - 1
        chunk_size = 1024 * 1024
        max_candidates = 512
        cursor = file_size
        candidates: list[int] = []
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
                                candidates.append(expected_end)
                                if len(candidates) >= max_candidates:
                                    return sorted(set(candidates), reverse=True)
                    search_from = position
                if start == 0:
                    break
                carry = block[:overlap]
                cursor = start
        return sorted(set(candidates), reverse=True)

    @staticmethod
    def _open_zip_at_end(file_path: Path, logical_end: int):
        """Return an open ZipFile over a bounded view ending at ``logical_end``."""
        stream = Path(file_path).open("rb")
        bounded = _BoundedReader(stream, logical_end)
        try:
            archive = zipfile.ZipFile(bounded, "r")
        except Exception:
            stream.close()
            raise
        return stream, archive

    @classmethod
    def _candidate_is_leading_zip(cls, file_path: Path, logical_end: int) -> bool:
        """Tell whether an EOCD candidate belongs to the ZIP at byte zero."""
        stream = None
        archive = None
        try:
            stream, archive = cls._open_zip_at_end(file_path, logical_end)
            entries = archive.infolist()
            if entries:
                return min(int(item.header_offset) for item in entries) == 0
            # Empty ZIPs have no local headers; their central directory starts
            # at offset zero only when the empty archive itself starts there.
            return int(getattr(archive, "start_dir", -1)) == 0
        except (OSError, ValueError, zipfile.BadZipFile, RuntimeError):
            return False
        finally:
            if archive is not None:
                archive.close()
            if stream is not None:
                stream.close()

    @classmethod
    def find_zip_logical_end(cls, file_path: Path) -> int | None:
        """Find the primary ZIP end for ZIP files, or an appended ZIP end otherwise.

        For a file beginning with a ZIP signature, select the EOCD whose local
        member headers begin at byte zero. This prevents a second valid ZIP
        appended to a DOCX/ZIP from replacing the real leading container.
        For non-ZIP carriers, return the last valid EOCD so appended ZIP tails
        can still be identified and inspected as embedded content.
        """
        candidates = cls._zip_eocd_candidates(Path(file_path))
        if not candidates:
            return None
        if cls.has_leading_zip_signature(Path(file_path)):
            for candidate in candidates:
                if cls._candidate_is_leading_zip(Path(file_path), candidate):
                    return candidate
            return None
        return candidates[0]

    @classmethod
    def find_appended_zip_bounds(cls, file_path: Path) -> tuple[int, int] | None:
        """Return the start/end offsets of a valid ZIP appended to a non-ZIP file.

        A standards-compliant ZIP EOCD (including its maximum-length comment)
        must occur within the final 65,557 bytes of the archive. Check this
        small tail window first so ordinary large text files do not incur a
        whole-file reverse scan just to rule out an appended ZIP.
        """
        path = Path(file_path)
        if cls.has_leading_zip_signature(path):
            return None
        file_size = path.stat().st_size
        tail_size = min(file_size, 22 + 65_535)
        with path.open("rb") as source:
            source.seek(file_size - tail_size)
            tail = source.read(tail_size)
        if b"PK\x05\x06" not in tail:
            return None
        logical_end = cls.find_zip_logical_end(path)
        if logical_end is None:
            return None
        stream = None
        archive = None
        try:
            stream, archive = cls._open_zip_at_end(path, logical_end)
            entries = archive.infolist()
            if not entries:
                return None
            start = min(int(item.header_offset) for item in entries)
            if start <= 0 or start >= logical_end:
                return None
            stream.seek(start)
            if stream.read(4) != b"PK\x03\x04":
                return None
            return start, logical_end
        except (OSError, ValueError, zipfile.BadZipFile, RuntimeError):
            return None
        finally:
            if archive is not None:
                archive.close()
            if stream is not None:
                stream.close()

    @classmethod
    @contextmanager
    def open_zip_package(cls, file_path: Path) -> Iterator[zipfile.ZipFile]:
        """Open the primary ZIP package, excluding any appended archive/data."""
        logical_end = cls.find_zip_logical_end(Path(file_path))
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

        if not FileDetector.has_leading_zip_signature(file_path):
            return False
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
        """Return True for UTF-8/BOM-marked text, including text before a ZIP tail."""
        try:
            with file_path.open("rb") as file:
                sample = file.read(8192)
        except OSError:
            return False

        if not sample:
            return True

        def acceptable_text(data: bytes) -> bool:
            if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
                decoder = codecs.getincrementaldecoder("utf-16")("strict")
            elif data.startswith(codecs.BOM_UTF8):
                decoder = codecs.getincrementaldecoder("utf-8-sig")("strict")
            else:
                decoder = codecs.getincrementaldecoder("utf-8")("strict")
            try:
                decoded = decoder.decode(data, final=False)
            except UnicodeDecodeError:
                return False
            controls = sum(
                1 for character in decoded
                if ord(character) < 32 and character not in "\t\n\r\f"
            )
            allowed_controls = max(4, int(len(decoded) * 0.005))
            return controls <= allowed_controls

        # Most ordinary text files finish here without an archive scan.
        if acceptable_text(sample):
            return True

        # A short text file followed by a binary ZIP tail may include that tail
        # in the first sample. Validate the archive and retry against only the
        # leading text segment before rejecting the format.
        appended_zip = FileDetector.find_appended_zip_bounds(file_path)
        if appended_zip is None or appended_zip[0] <= 0:
            # A ZIP followed by so much other data that its end record is not
            # near the end of the file: judge the text before the ZIP header.
            start = sample.find(b"PK\x03\x04")
            return start > 0 and acceptable_text(sample[:start])
        try:
            with file_path.open("rb") as file:
                sample = file.read(min(8192, appended_zip[0]))
        except OSError:
            return False
        return acceptable_text(sample)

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
        if header[:4] in {b"PK\x03\x04", b"PK\x05\x06"} and self.is_zip_package(file_path):
            return "docx" if self.is_docx_package(file_path) else "zip"

        # A text file may legitimately begin with BM or PK. Signature prefixes
        # alone are not enough to classify it as a binary format.
        if self.looks_like_text(file_path):
            return "txt"

        raise ValueError("Unsupported or unrecognized file format.")
