from __future__ import annotations

import stat
from collections import Counter
import zipfile
from pathlib import Path
from typing import Any

from ...core.file_detector import FileDetector
from ...core.plugin_interface import BasePlugin


class ZipArchivePlugin(BasePlugin):
    """Read-only ZIP archive forensics; it never extracts or executes members."""

    MAX_ARCHIVE_SIZE = 256 * 1024 * 1024
    MAX_EXPANDED_SIZE = 512 * 1024 * 1024
    MAX_ENTRIES = 20_000
    MAX_REPORTED_ENTRIES = 1_000

    @property
    def name(self) -> str:
        return "ZIP Archive Plugin"

    @property
    def supported_formats(self) -> tuple[str, ...]:
        return ("zip",)

    @property
    def payload_formats(self) -> tuple[str, ...]:
        return ()

    def detect_format(self, carrier_path: Path) -> str | None:
        try:
            if FileDetector.is_zip_package(Path(carrier_path)) and not FileDetector.is_docx_package(Path(carrier_path)):
                return "zip"
        except OSError:
            return None
        return None

    @staticmethod
    def _name_findings(name: str) -> list[str]:
        findings: list[str] = []
        normalized = name.replace("\\", "/")
        parts = normalized.split("/")
        if normalized.startswith("/") or (len(normalized) > 1 and normalized[1] == ":"):
            findings.append("absolute_path")
        if ".." in parts:
            findings.append("path_traversal_component")
        if any(ord(char) < 32 for char in name):
            findings.append("control_character")
        if name.endswith((".", " ")):
            findings.append("trailing_dot_or_space")
        reserved = {"con", "prn", "aux", "nul"}
        reserved.update(f"com{i}" for i in range(1, 10))
        reserved.update(f"lpt{i}" for i in range(1, 10))
        if parts and parts[-1].split(".", 1)[0].casefold() in reserved:
            findings.append("reserved_windows_device_name")
        return findings

    def analyze(self, carrier_path: Path) -> dict[str, Any]:
        carrier_path = Path(carrier_path)
        if not carrier_path.is_file():
            raise FileNotFoundError(f"ZIP archive not found: {carrier_path}")
        file_size = carrier_path.stat().st_size
        if file_size > self.MAX_ARCHIVE_SIZE:
            raise ValueError("ZIP archive exceeds the 256 MB inspection safety limit.")

        try:
            with FileDetector.open_zip_package(carrier_path) as archive:
                entries = archive.infolist()
                if len(entries) > self.MAX_ENTRIES:
                    raise ValueError("ZIP archive contains too many entries for safe inspection.")
                expanded_size = sum(item.file_size for item in entries)
                if expanded_size > self.MAX_EXPANDED_SIZE:
                    raise ValueError("ZIP expanded size exceeds the 512 MB inspection limit.")
                names = [item.filename for item in entries]
                duplicate_counts = Counter(names)
                duplicates = sorted(name for name, count in duplicate_counts.items() if count > 1)
                member_records: list[dict[str, Any]] = []
                suspicious_members: list[dict[str, Any]] = []
                unusual_timestamps: list[dict[str, Any]] = []
                high_ratios: list[dict[str, Any]] = []
                symlinks: list[str] = []
                for item in entries[: self.MAX_REPORTED_ENTRIES]:
                    name_flags = self._name_findings(item.filename)
                    record = {
                        "name": item.filename[:500],
                        "compressed_size": item.compress_size,
                        "uncompressed_size": item.file_size,
                        "crc32": f"{item.CRC:08x}",
                        "compression_method": item.compress_type,
                        "encrypted": bool(item.flag_bits & 1),
                        "timestamp": list(item.date_time),
                        "is_directory": item.is_dir(),
                        "name_findings": name_flags,
                    }
                    member_records.append(record)
                    if name_flags:
                        suspicious_members.append({"name": item.filename[:500], "findings": name_flags})
                    year = item.date_time[0]
                    if year < 1980 or year > 2107:
                        unusual_timestamps.append({"name": item.filename[:500], "timestamp": list(item.date_time)})
                    if item.compress_size and item.file_size > 1_000_000:
                        ratio = item.file_size / item.compress_size
                        if ratio > 100:
                            high_ratios.append({"name": item.filename[:500], "ratio": round(ratio, 2)})
                    unix_mode = (item.external_attr >> 16) & 0xFFFF
                    if stat.S_IFMT(unix_mode) == stat.S_IFLNK:
                        symlinks.append(item.filename[:500])
                crc_error_member = archive.testzip()
                logical_end = FileDetector.find_zip_logical_end(carrier_path)
                trailing_bytes = max(0, file_size - logical_end) if logical_end is not None else None
                return {
                    "file_name": carrier_path.name,
                    "format": "zip",
                    "file_size_bytes": file_size,
                    "archive": {
                        "member_count": len(entries),
                        "reported_member_count": len(member_records),
                        "member_list_truncated": len(entries) > len(member_records),
                        "total_compressed_bytes": sum(item.compress_size for item in entries),
                        "total_uncompressed_bytes": expanded_size,
                        "archive_comment": archive.comment.decode("utf-8", "replace")[:2000],
                        "duplicate_member_names": duplicates,
                        "suspicious_member_names": suspicious_members,
                        "unusual_timestamps": unusual_timestamps,
                        "high_compression_ratios": high_ratios,
                        "symbolic_link_members": symlinks,
                        "crc_integrity_check": "failed" if crc_error_member else "passed",
                        "crc_error_member": crc_error_member,
                        "trailing_bytes_after_eocd": trailing_bytes,
                        "members": member_records,
                        "notes": [
                            "ZIP member inspection is metadata-focused and does not extract files.",
                            "CRC checks detect accidental corruption but are not cryptographic authenticity checks.",
                            "An archive's central directory and member metadata are untrusted input.",
                        ],
                    },
                }
        except (zipfile.BadZipFile, OSError, RuntimeError) as error:
            raise ValueError(f"Could not safely inspect ZIP archive: {error}") from error

    def embed(self, carrier_path: Path, payload_path: Path, output_path: Path, password: str | None = None) -> Path:
        raise NotImplementedError("ZIP archive support is analysis-only; payload embedding is not implemented.")

    def extract(self, carrier_path: Path, output_dir: Path, password: str | None = None) -> Path:
        raise NotImplementedError("ZIP archive support is analysis-only; payload extraction is not implemented.")
