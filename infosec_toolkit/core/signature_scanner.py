from __future__ import annotations

import mmap
import re
import struct
import zlib
from pathlib import Path
from typing import Any


def plausible_stream_signature(packed: bytes, offset: int, label: str) -> bool:
    """Reject chance hits of three-byte magics in packed LSB noise."""
    head = packed[offset:offset + 10]
    if label == "JPEG":
        if len(head) < 6 or head[3] not in (*range(0xE0, 0xF0), 0xDB):
            return False
        length = int.from_bytes(head[4:6], "big")
        following = offset + 4 + length
        return length >= 2 and (following >= len(packed) or packed[following] == 0xFF)
    if label == "GZIP":
        return len(head) == 10 and not head[3] & 0xE0 and head[8] in (0, 2, 4) and (head[9] <= 13 or head[9] == 255)
    return True


def find_stream_signature(packed: bytes, signature: bytes, label: str) -> int:
    """Return the first plausible offset of ``signature``, or -1."""
    offset = packed.find(signature)
    while offset >= 0 and not plausible_stream_signature(packed, offset, label):
        offset = packed.find(signature, offset + 1)
    return offset


class EmbeddedSignatureScanner:
    """Perform bounded, format-aware checks for embedded file signatures.

    A short magic-byte match is only a candidate. Before reporting it, the
    scanner validates a small amount of format-specific structure. It also
    suppresses the primary container's own structural markers (ZIP headers in
    DOCX/ZIP, or JPEG's own SOI) so normal container layout is not reported as
    hidden content. This remains triage, not a replacement for full parsers.
    """

    SIGNATURES: tuple[tuple[str, bytes], ...] = (
        ("PNG image", b"\x89PNG\r\n\x1a\n"),
        ("JPEG image", b"\xff\xd8\xff"),
        ("GIF image", b"GIF87a"),
        ("GIF image", b"GIF89a"),
        ("PDF document", b"%PDF-"),
        ("ZIP local file header", b"PK\x03\x04"),
        ("ZIP empty archive/end record", b"PK\x05\x06"),
        ("GZIP stream", b"\x1f\x8b\x08"),
        ("7-Zip archive", b"7z\xbc\xaf\x27\x1c"),
        ("RAR archive", b"Rar!\x1a\x07"),
        ("ELF executable", b"\x7fELF"),
        ("Windows executable", b"MZ"),
    )
    CHUNK_SIZE = 1024 * 1024
    MAX_SCAN_BYTES = 250 * 1024 * 1024
    MAX_MATCHES = 200
    CONTAINER_MARKERS = {
        "zip": {"ZIP local file header", "ZIP empty archive/end record"},
        "docx": {"ZIP local file header", "ZIP empty archive/end record"},
        "jpeg": {"JPEG image"},
    }

    @staticmethod
    def _candidate_valid(file_path: Path, offset: int, label: str) -> bool:
        """Validate a signature candidate using bounded reads only."""
        size = file_path.stat().st_size
        if offset < 0 or offset >= size:
            return False
        try:
            with file_path.open("rb") as stream:
                stream.seek(offset)
                if label == "PNG image":
                    data = stream.read(33)
                    if len(data) != 33 or data[8:12] != b"\x00\x00\x00\r" or data[12:16] != b"IHDR":
                        return False
                    width, height = struct.unpack(">II", data[16:24])
                    bit_depth, color_type, compression, filtering, interlace = data[24:29]
                    if not width or not height or bit_depth not in {1, 2, 4, 8, 16} or color_type not in {0, 2, 3, 4, 6}:
                        return False
                    if compression != 0 or filtering != 0 or interlace not in {0, 1}:
                        return False
                    return (zlib.crc32(data[12:29]) & 0xFFFFFFFF) == int.from_bytes(data[29:33], "big")

                if label == "JPEG image":
                    # A three-byte SOI prefix occurs by chance in image/audio
                    # samples. Validate the marker stream through a real SOF
                    # frame header and SOS scan header instead of accepting a
                    # merely plausible 16-bit segment length.
                    if stream.read(2) != b"\xff\xd8":
                        return False
                    valid_sof_markers = {
                        0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
                        0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF,
                    }
                    found_frame = False
                    consumed = 2
                    for _ in range(64):
                        if consumed > 256 * 1024:
                            return False
                        byte = stream.read(1)
                        consumed += len(byte)
                        if byte != b"\xff":
                            return False
                        marker_byte = stream.read(1)
                        consumed += len(marker_byte)
                        while marker_byte == b"\xff":
                            marker_byte = stream.read(1)
                            consumed += len(marker_byte)
                        if len(marker_byte) != 1:
                            return False
                        marker = marker_byte[0]
                        if marker == 0xD9:
                            return found_frame
                        if marker == 0xDA:
                            length_raw = stream.read(2)
                            if len(length_raw) != 2:
                                return False
                            segment_length = int.from_bytes(length_raw, "big")
                            if segment_length < 6 or offset + consumed + segment_length - 2 > size:
                                return False
                            scan_header = stream.read(segment_length - 2)
                            if len(scan_header) != segment_length - 2:
                                return False
                            components = scan_header[0]
                            return found_frame and components in {1, 3, 4} and segment_length == 6 + 2 * components
                        if marker in {0xD8, 0x01} or 0xD0 <= marker <= 0xD7:
                            continue
                        length_raw = stream.read(2)
                        if len(length_raw) != 2:
                            return False
                        segment_length = int.from_bytes(length_raw, "big")
                        if segment_length < 2 or offset + consumed + segment_length - 2 > size:
                            return False
                        segment = stream.read(segment_length - 2)
                        if len(segment) != segment_length - 2:
                            return False
                        consumed += segment_length
                        if marker in valid_sof_markers:
                            if len(segment) < 6:
                                return False
                            precision = segment[0]
                            height = int.from_bytes(segment[1:3], "big")
                            width = int.from_bytes(segment[3:5], "big")
                            components = segment[5]
                            if (
                                precision not in {8, 12, 16}
                                or width <= 0
                                or height <= 0
                                or components not in {1, 3, 4}
                                or segment_length != 8 + 3 * components
                            ):
                                return False
                            found_frame = True
                    return False

                if label == "GIF image":
                    head = stream.read(13)
                    if len(head) != 13 or head[:6] not in {b"GIF87a", b"GIF89a"}:
                        return False
                    width, height = struct.unpack("<HH", head[6:10])
                    return width > 0 and height > 0

                if label == "PDF document":
                    head = stream.read(8)
                    return len(head) >= 8 and head[:5] == b"%PDF-" and head[5:6] in {b"1", b"2"} and head[6:7] == b"." and head[7:8].isdigit()

                if label == "ZIP local file header":
                    header = stream.read(30)
                    if len(header) != 30 or header[:4] != b"PK\x03\x04":
                        return False
                    flags, method = struct.unpack_from("<HH", header, 6)
                    compressed_size = int.from_bytes(header[18:22], "little")
                    filename_length, extra_length = struct.unpack_from("<HH", header, 26)
                    if filename_length == 0 or filename_length > 4096 or method not in {0, 8, 12, 14, 93, 95, 99}:
                        return False
                    name = stream.read(filename_length)
                    if len(name) != filename_length or not name.strip(b"\x00"):
                        return False
                    data_start = offset + 30 + filename_length + extra_length
                    if data_start > size:
                        return False
                    if not (flags & 0x08) and data_start + compressed_size > size:
                        return False
                    return True

                if label == "ZIP empty archive/end record":
                    record = stream.read(22)
                    if len(record) != 22 or record[:4] != b"PK\x05\x06":
                        return False
                    disk, cd_disk, disk_entries, entries = struct.unpack_from("<HHHH", record, 4)
                    comment_length = int.from_bytes(record[20:22], "little")
                    return disk == 0 and cd_disk == 0 and disk_entries == entries == 0 and offset + 22 + comment_length <= size

                if label == "GZIP stream":
                    head = stream.read(10)
                    return len(head) == 10 and head[:3] == b"\x1f\x8b\x08" and (head[3] & 0xE0) == 0

                if label == "7-Zip archive":
                    head = stream.read(32)
                    return len(head) >= 32 and head[:6] == b"7z\xbc\xaf\x27\x1c" and head[6] <= 4

                if label == "RAR archive":
                    head = stream.read(8)
                    return len(head) == 8 and head[:7] == b"Rar!\x1a\x07\x00"

                if label == "ELF executable":
                    head = stream.read(16)
                    return len(head) == 16 and head[:4] == b"\x7fELF" and head[4] in {1, 2} and head[5] in {1, 2} and head[6] == 1

                if label == "Windows executable":
                    head = stream.read(64)
                    if len(head) < 64 or head[:2] != b"MZ":
                        return False
                    pe_offset = int.from_bytes(head[0x3C:0x40], "little")
                    if pe_offset < 64 or pe_offset + 4 > size:
                        return False
                    stream.seek(offset + pe_offset)
                    return stream.read(4) == b"PE\x00\x00"
        except (OSError, ValueError, struct.error):
            return False
        return False

    @classmethod
    def _attachment_ranges(cls, file_path: Path) -> list[tuple[int, int]]:
        """Byte ranges of PDF embedded-file streams (attachments).

        The file is memory-mapped rather than read into memory, is subject to
        the signature-scan size limit, and each byte range is searched once.
        """
        size = file_path.stat().st_size
        if size == 0 or size > cls.MAX_SCAN_BYTES:
            return []
        ranges: list[tuple[int, int]] = []
        with file_path.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
            searched_to = 0
            for match in re.finditer(rb"/Type\s*/EmbeddedFile\b", data):
                if match.start() < searched_to:
                    continue
                start = data.find(b"stream", match.end(), match.end() + 4096)
                if start < 0 or data.find(b"endobj", match.end(), start) >= 0:
                    continue
                end = data.find(b"endstream", start + 6)
                if end < 0:
                    break  # no later stream can be terminated either
                ranges.append((start, end))
                searched_to = end
                if len(ranges) >= cls.MAX_MATCHES:
                    break
        return ranges

    @classmethod
    def scan(cls, file_path: Path, expected_format: str | None = None) -> dict[str, Any]:
        file_path = Path(file_path)
        file_size = file_path.stat().st_size
        if file_size > cls.MAX_SCAN_BYTES:
            return {
                "performed": False,
                "matches": [],
                "match_count": 0,
                "note": f"Signature scan skipped because the file exceeds {cls.MAX_SCAN_BYTES} bytes.",
            }

        normalized_format = (expected_format or "").lower().lstrip(".")
        suppressed = cls.CONTAINER_MARKERS.get(normalized_format, set())
        overlap = max(len(signature) for _, signature in cls.SIGNATURES) - 1
        matches: list[dict[str, Any]] = []
        carry = b""
        base_offset = 0
        with file_path.open("rb") as stream:
            while True:
                block = stream.read(cls.CHUNK_SIZE)
                if not block:
                    break
                data = carry + block
                data_offset = base_offset - len(carry)
                for label, signature in cls.SIGNATURES:
                    if label in suppressed:
                        continue
                    search_from = 0
                    while True:
                        position = data.find(signature, search_from)
                        if position < 0:
                            break
                        absolute_offset = data_offset + position
                        # Ignore the carrier's own leading signature and
                        # avoid considering a carry-only duplicate twice.
                        if (
                            absolute_offset > 0
                            and absolute_offset + len(signature) > base_offset
                            and cls._candidate_valid(file_path, absolute_offset, label)
                        ):
                            matches.append({
                                "signature": label,
                                "offset_bytes": absolute_offset,
                                "offset_hex": hex(absolute_offset),
                                "signature_hex": signature.hex(" "),
                                "validation": "signature and basic structure validated",
                            })
                            if len(matches) >= cls.MAX_MATCHES:
                                break
                        search_from = position + 1
                    if len(matches) >= cls.MAX_MATCHES:
                        break
                if len(matches) >= cls.MAX_MATCHES:
                    break
                base_offset += len(block)
                carry = data[-overlap:] if overlap else b""

        matches.sort(key=lambda item: (item["offset_bytes"], item["signature"]))
        if normalized_format == "pdf":
            ranges = cls._attachment_ranges(file_path)
            for item in matches:
                item["inside_pdf_attachment"] = any(a <= item["offset_bytes"] < b for a, b in ranges)
        return {
            "performed": True,
            "matches": matches,
            "match_count": len(matches),
            "match_limit_reached": len(matches) >= cls.MAX_MATCHES,
            "note": (
                "Candidates are checked against basic format structure. Compressed, encrypted or arbitrary data can still contain false positives."
            ),
        }
