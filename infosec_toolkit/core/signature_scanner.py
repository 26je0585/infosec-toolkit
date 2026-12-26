from __future__ import annotations

from pathlib import Path
from typing import Any


class EmbeddedSignatureScanner:
    """Perform a bounded scan for common embedded file signatures.

    This lightweight scanner is a useful triage aid, not a replacement for
    binwalk or a full parser. Matches can be false positives in compressed,
    encrypted or arbitrary binary data.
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
    )
    CHUNK_SIZE = 1024 * 1024
    MAX_SCAN_BYTES = 250 * 1024 * 1024
    MAX_MATCHES = 200

    @classmethod
    def scan(cls, file_path: Path, expected_format: str | None = None) -> dict[str, Any]:
        file_path = Path(file_path)
        file_size = file_path.stat().st_size
        if expected_format == "docx":
            return {
                "performed": False,
                "matches": [],
                "match_count": 0,
                "note": (
                    "Raw signature scanning is skipped for DOCX because it is a ZIP package; "
                    "internal ZIP member headers are expected. The document plugin inspects "
                    "embedded objects and the header analyzer checks the ZIP end record."
                ),
            }
        if file_size > cls.MAX_SCAN_BYTES:
            return {
                "performed": False,
                "matches": [],
                "match_count": 0,
                "note": f"Signature scan skipped because the file exceeds {cls.MAX_SCAN_BYTES} bytes.",
            }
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
                    search_from = 0
                    while True:
                        position = data.find(signature, search_from)
                        if position < 0:
                            break
                        absolute_offset = data_offset + position
                        # Ignore the file's own primary signature at byte zero.
                        if absolute_offset > 0 and absolute_offset + len(signature) > base_offset:
                            matches.append({
                                "signature": label,
                                "offset_bytes": absolute_offset,
                                "offset_hex": hex(absolute_offset),
                                "signature_hex": signature.hex(" "),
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
        return {
            "performed": True,
            "matches": matches,
            "match_count": len(matches),
            "match_limit_reached": len(matches) >= cls.MAX_MATCHES,
            "note": (
                "Embedded signatures are leads for further inspection; compressed data can contain false positives."
            ),
        }
