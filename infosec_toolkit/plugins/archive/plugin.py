from __future__ import annotations

import io
import stat
import struct
import zipfile
from collections import Counter
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from ...core.file_detector import FileDetector
from ...core.signature_scanner import EmbeddedSignatureScanner
from ...core.nested_analysis import MAX_NESTED_IMAGE_BYTES, analyze_nested_image_bytes, looks_like_image_prefix
from ...core.payload_codec import PayloadCodec
from ...core.payload_workflow import embed_with_processor, extract_with_processor
from ...core.plugin_interface import BasePlugin
from ...core.safe_io import exclusive_binary_file


class ZipPayloadProcessor:
    """Store one bounded toolkit payload as a ZIP member without extracting it."""

    MEMBER_NAME = "_infosec/InfosecToolkitPayload.ifspayld"
    MAX_ARCHIVE_SIZE = 256 * 1024 * 1024
    MAX_EXPANDED_SIZE = 512 * 1024 * 1024
    MAX_ENTRIES = 20_000

    @classmethod
    def _open(cls, path: Path) -> zipfile.ZipFile:
        if path.stat().st_size > cls.MAX_ARCHIVE_SIZE:
            raise ValueError("ZIP carrier exceeds the 256 MB safety limit.")
        return zipfile.ZipFile(path, "r")

    @classmethod
    def embed(cls, carrier_path: Path, payload_path: Path, output_path: Path) -> Path:
        carrier_path, payload_path, output_path = map(Path, (carrier_path, payload_path, output_path))
        if output_path.resolve() in {carrier_path.resolve(), payload_path.resolve()}:
            raise ValueError("ZIP output must not overwrite the original carrier or payload.")
        if output_path.exists():
            raise FileExistsError(f"Output file already exists: {output_path}")
        payload_size = payload_path.stat().st_size
        PayloadCodec.validate_package_payload_size(payload_path.name, payload_size)
        package = PayloadCodec.encode(payload_path.name, payload_path.read_bytes())
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with cls._open(carrier_path) as source:
            entries = source.infolist()
            if len(entries) > cls.MAX_ENTRIES:
                raise ValueError("ZIP archive contains too many entries.")
            if sum(item.file_size for item in entries) > cls.MAX_EXPANDED_SIZE:
                raise ValueError("ZIP expanded content exceeds the 512 MB safety limit.")
            if any(item.filename == cls.MEMBER_NAME for item in entries):
                raise ValueError("ZIP already contains an Infosec Toolkit payload member.")
            with exclusive_binary_file(output_path) as raw_output:
                with zipfile.ZipFile(raw_output, "w") as destination:
                    destination.comment = source.comment
                    for info in entries:
                        if info.flag_bits & 1:
                            raise ValueError("Encrypted ZIP members cannot be copied safely by this operation.")
                        # Keep metadata and compression settings while copying the member bytes.
                        destination.writestr(info, source.read(info))
                    destination.writestr(cls.MEMBER_NAME, package, compress_type=zipfile.ZIP_STORED)
        return output_path

    @classmethod
    def extract(cls, carrier_path: Path, output_dir: Path) -> Path:
        carrier_path = Path(carrier_path)
        output_dir = Path(output_dir)
        with cls._open(carrier_path) as archive:
            entries = [item for item in archive.infolist() if item.filename == cls.MEMBER_NAME]
            if len(entries) != 1:
                raise ValueError("No unique Infosec Toolkit payload member was found in this ZIP.")
            info = entries[0]
            if info.flag_bits & 1:
                raise ValueError("The Infosec Toolkit payload member is encrypted at the ZIP layer.")
            package_limit = PayloadCodec.MAX_ENCODED_PAYLOAD_SIZE + PayloadCodec.MAX_FILENAME_BYTES + PayloadCodec.HEADER.size
            if info.file_size > package_limit:
                raise ValueError("ZIP payload member exceeds the safe extraction limit.")
            with archive.open(info, "r") as stream:
                package = stream.read(package_limit + 1)
            if len(package) > package_limit:
                raise ValueError("ZIP payload member expands beyond the safe extraction limit.")
        recovered = PayloadCodec.decode(package)
        output_dir.mkdir(parents=True, exist_ok=True)
        output_path = output_dir / recovered["filename"]
        with exclusive_binary_file(output_path) as stream:
            stream.write(recovered["payload"])
        return output_path


class ZipArchivePlugin(BasePlugin):
    """Bounded ZIP archive forensics plus optional payload round trips."""

    MAX_ARCHIVE_SIZE = 256 * 1024 * 1024
    MAX_EXPANDED_SIZE = 512 * 1024 * 1024
    MAX_ENTRIES = 20_000
    MAX_REPORTED_ENTRIES = 1_000
    MAX_NESTED_DEPTH = 5
    MAX_NESTED_ARCHIVE_BYTES = 16 * 1024 * 1024
    MAX_NESTED_TOTAL_BYTES = 64 * 1024 * 1024
    MAX_NESTED_IMAGE_COUNT = 32
    MAX_NESTED_IMAGE_TOTAL_BYTES = 32 * 1024 * 1024
    MAX_MEMBER_SIGNATURE_BYTES = 8 * 1024 * 1024
    MAX_MEMBER_SIGNATURE_TOTAL_BYTES = 64 * 1024 * 1024
    MAX_MEMBER_SIGNATURE_COUNT = 128

    @property
    def name(self) -> str:
        return "ZIP Archive Plugin"

    @property
    def supported_formats(self) -> tuple[str, ...]:
        return ("zip",)

    @property
    def payload_formats(self) -> tuple[str, ...]:
        return ("zip",)

    def detect_format(self, carrier_path: Path) -> str | None:
        try:
            path = Path(carrier_path)
            # ZIP parsing is also used to discover valid archives appended to
            # other carriers. That must not make this plugin claim the outer
            # file. Only a leading ZIP signature identifies a ZIP carrier.
            if not FileDetector.has_leading_zip_signature(path):
                return None
            if FileDetector.is_docx_package(path):
                return None
            if FileDetector.is_zip_package(path):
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

    @staticmethod
    def _crc_check(archive: zipfile.ZipFile, entries: list[zipfile.ZipInfo]) -> dict[str, Any]:
        errors: list[str] = []
        skipped: list[str] = []
        checked = 0
        for info in entries:
            if info.is_dir():
                continue
            if info.flag_bits & 1:
                skipped.append(info.filename[:500])
                continue
            try:
                with archive.open(info, "r") as member:
                    while member.read(1024 * 1024):
                        pass
                checked += 1
            except (zipfile.BadZipFile, RuntimeError, OSError, EOFError) as error:
                errors.append(f"{info.filename[:400]} ({type(error).__name__})")
        status = "failed" if errors else "partial" if skipped else "passed"
        return {"status": status, "checked_member_count": checked, "skipped_encrypted_members": skipped[:200], "errors": errors[:200]}

    @staticmethod
    def _unclaimed_ranges(path: Path, archive: zipfile.ZipFile) -> dict[str, Any]:
        """Report prefix/gap/trailing ranges not covered by local member records."""
        try:
            file_size = path.stat().st_size
            central_start = int(getattr(archive, "start_dir", 0))
            ranges: list[tuple[int, int]] = []
            with path.open("rb") as stream:
                for info in archive.infolist():
                    offset = int(info.header_offset)
                    stream.seek(offset)
                    header = stream.read(30)
                    if len(header) != 30 or header[:4] != b"PK\x03\x04":
                        continue
                    name_length, extra_length = struct.unpack_from("<HH", header, 26)
                    data_start = offset + 30 + name_length + extra_length
                    data_end = data_start + int(info.compress_size)
                    # Account for common data descriptors without claiming bytes
                    # beyond the start of the central directory.
                    descriptor = 16 if info.flag_bits & 0x08 else 0
                    ranges.append((offset, min(data_end + descriptor, central_start)))
            ranges.sort()
            gaps: list[dict[str, int | str]] = []
            cursor = 0
            for start, end in ranges:
                if start > cursor:
                    gaps.append({"start_offset": cursor, "end_offset": start, "length_bytes": start - cursor, "kind": "prefix" if cursor == 0 else "gap_between_members"})
                cursor = max(cursor, end)
            if central_start > cursor:
                gaps.append({"start_offset": cursor, "end_offset": central_start, "length_bytes": central_start - cursor, "kind": "gap_before_central_directory"})
            logical_end = FileDetector.find_zip_logical_end(path)
            if logical_end is not None and file_size > logical_end:
                gaps.append({"start_offset": logical_end, "end_offset": file_size, "length_bytes": file_size - logical_end, "kind": "trailing_data"})
            return {"unclaimed_byte_ranges": gaps[:500], "prefix_data_bytes": next((g["length_bytes"] for g in gaps if g["kind"] == "prefix"), 0), "gap_detection_note": "Ranges are inferred from ZIP local headers and central directory offsets; data descriptors and ZIP64 variants may leave conservative boundary uncertainty."}
        except (OSError, ValueError, struct.error):
            return {"unclaimed_byte_ranges": [], "prefix_data_bytes": None, "gap_detection_note": "Byte-range mapping was unavailable for this archive."}

    def _scan_member_signatures(
        self,
        archive: zipfile.ZipFile,
        info: zipfile.ZipInfo,
        budget: dict[str, int | bool],
    ) -> dict[str, Any]:
        """Scan bounded member content for validated signatures beyond byte zero."""
        if int(budget["count"]) >= self.MAX_MEMBER_SIGNATURE_COUNT:
            budget["limited"] = True
            return {"status": "skipped_member_count_limit"}
        if info.file_size > self.MAX_MEMBER_SIGNATURE_BYTES:
            budget["limited"] = True
            return {
                "status": "skipped_member_size_limit",
                "declared_size_bytes": info.file_size,
                "limit_bytes": self.MAX_MEMBER_SIGNATURE_BYTES,
            }
        if int(budget["bytes"]) + info.file_size > self.MAX_MEMBER_SIGNATURE_TOTAL_BYTES:
            budget["limited"] = True
            return {"status": "skipped_total_size_limit", "declared_size_bytes": info.file_size}
        try:
            with archive.open(info, "r") as member_stream:
                content = member_stream.read(self.MAX_MEMBER_SIGNATURE_BYTES + 1)
            if len(content) > self.MAX_MEMBER_SIGNATURE_BYTES:
                budget["limited"] = True
                return {"status": "skipped_member_size_limit", "actual_size_bytes": len(content)}
            budget["bytes"] = int(budget["bytes"]) + len(content)
            budget["count"] = int(budget["count"]) + 1
            with TemporaryDirectory(prefix="infosec-zip-member-scan-") as temporary:
                member_path = Path(temporary) / "member.bin"
                member_path.write_bytes(content)
                try:
                    detected_format = FileDetector().detect(member_path)
                except ValueError:
                    detected_format = None
                scan = EmbeddedSignatureScanner.scan(member_path, expected_format=detected_format)
            matches = scan.get("matches", []) if isinstance(scan, dict) else []
            return {
                "status": "inspected",
                "detected_format": detected_format,
                "match_count": len(matches) if isinstance(matches, list) else 0,
                "matches": matches[:50] if isinstance(matches, list) else [],
                "scan_performed": bool(scan.get("performed", False)) if isinstance(scan, dict) else False,
            }
        except (KeyError, OSError, RuntimeError, zipfile.BadZipFile, NotImplementedError):
            return {"status": "member_read_error"}

    def _nested_images(
        self,
        archive: zipfile.ZipFile,
        parent: str,
        budget: dict[str, int | bool],
    ) -> list[dict[str, Any]]:
        """Analyse bounded image members without extracting to user paths."""
        findings: list[dict[str, Any]] = []
        for info in archive.infolist():
            if info.is_dir():
                continue
            if int(budget["count"]) >= self.MAX_NESTED_IMAGE_COUNT:
                # Keep counting so the report states how many were not analysed.
                try:
                    with archive.open(info, "r") as member_stream:
                        if looks_like_image_prefix(member_stream.read(16)):
                            budget["skipped"] = int(budget.get("skipped", 0)) + 1
                            budget["limited"] = True
                except (KeyError, OSError, RuntimeError, zipfile.BadZipFile, NotImplementedError):
                    budget["skipped"] = int(budget.get("skipped", 0)) + 1
                    budget["limited"] = True
                continue
            if info.flag_bits & 1:
                # Do not attempt to decrypt an archive member just to inspect it.
                if Path(info.filename).suffix.lower() in {".png", ".bmp", ".jpg", ".jpeg", ".gif", ".tif", ".tiff", ".webp"}:
                    findings.append({"member": f"{parent}{info.filename}"[:500], "status": "skipped_encrypted"})
                    budget["limited"] = True
                continue
            try:
                with archive.open(info, "r") as member_stream:
                    prefix = member_stream.read(16)
                    if not looks_like_image_prefix(prefix):
                        continue
                    if info.file_size > MAX_NESTED_IMAGE_BYTES:
                        findings.append({"member": f"{parent}{info.filename}"[:500], "status": "skipped_member_size_limit", "size_bytes": info.file_size, "limit_bytes": MAX_NESTED_IMAGE_BYTES})
                        budget["limited"] = True
                        continue
                    if int(budget["bytes"]) + info.file_size > self.MAX_NESTED_IMAGE_TOTAL_BYTES:
                        findings.append({"member": f"{parent}{info.filename}"[:500], "status": "skipped_total_size_limit", "size_bytes": info.file_size})
                        budget["limited"] = True
                        continue
                    content = prefix + member_stream.read(MAX_NESTED_IMAGE_BYTES + 1 - len(prefix))
                if len(content) > MAX_NESTED_IMAGE_BYTES:
                    findings.append({"member": f"{parent}{info.filename}"[:500], "status": "skipped_member_size_limit", "size_bytes": len(content), "limit_bytes": MAX_NESTED_IMAGE_BYTES})
                    budget["limited"] = True
                    continue
                budget["bytes"] = int(budget["bytes"]) + len(content)
                budget["count"] = int(budget["count"]) + 1
                result = analyze_nested_image_bytes(content, f"{parent}{info.filename}")
                if result is not None:
                    findings.append(result)
            except (KeyError, OSError, RuntimeError, zipfile.BadZipFile, NotImplementedError):
                findings.append({"member": f"{parent}{info.filename}"[:500], "status": "member_read_error"})
        return findings[:500]

    def _nested_archives(
        self,
        archive: zipfile.ZipFile,
        parent: str = "",
        depth: int = 0,
        budget: list[int] | None = None,
        image_findings: list[dict[str, Any]] | None = None,
        image_budget: dict[str, int | bool] | None = None,
    ) -> list[dict[str, Any]]:
        """Inspect nested ZIP/JARs by content under explicit depth/byte budgets."""
        if budget is None:
            budget = [0]
        if image_findings is None:
            image_findings = []
        if image_budget is None:
            image_budget = {"count": 0, "bytes": 0, "limited": False}

        image_findings.extend(self._nested_images(archive, parent, image_budget))
        findings: list[dict[str, Any]] = []
        for info in archive.infolist():
            if info.is_dir():
                continue
            is_named_archive = info.filename.lower().endswith((".zip", ".jar"))
            if info.flag_bits & 1:
                if is_named_archive:
                    findings.append({"path": f"{parent}{info.filename}", "depth": depth + 1, "status": "skipped_encrypted"})
                continue
            try:
                with archive.open(info, "r") as member_stream:
                    prefix = member_stream.read(4)
                looks_like_zip = prefix in {b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"}
            except (OSError, RuntimeError, zipfile.BadZipFile, NotImplementedError):
                if is_named_archive:
                    findings.append({"path": f"{parent}{info.filename}", "status": "member_read_error"})
                continue
            if not (is_named_archive or looks_like_zip):
                continue
            path_name = f"{parent}{info.filename}"
            if info.file_size > self.MAX_NESTED_ARCHIVE_BYTES:
                findings.append({"path": path_name, "depth": depth + 1, "status": "skipped_member_size_limit", "size_bytes": info.file_size, "limit_bytes": self.MAX_NESTED_ARCHIVE_BYTES})
                continue
            if budget[0] + info.file_size > self.MAX_NESTED_TOTAL_BYTES:
                findings.append({"path": path_name, "depth": depth + 1, "status": "skipped_total_budget", "size_bytes": info.file_size})
                continue
            try:
                with archive.open(info, "r") as member_stream:
                    payload = member_stream.read(self.MAX_NESTED_ARCHIVE_BYTES + 1)
                if len(payload) > self.MAX_NESTED_ARCHIVE_BYTES:
                    findings.append({"path": path_name, "depth": depth + 1, "status": "skipped_member_size_limit", "size_bytes": len(payload)})
                    continue
                budget[0] += len(payload)
                with zipfile.ZipFile(io.BytesIO(payload), "r") as nested:
                    nested_infos = nested.infolist()
                    nested_entry = {
                        "path": path_name,
                        "depth": depth + 1,
                        "member_count": len(nested_infos),
                        "member_names": [item.filename[:300] for item in nested_infos[:100]],
                        "status": "inspected",
                    }
                    findings.append(nested_entry)
                    if depth + 1 >= self.MAX_NESTED_DEPTH:
                        # Images in the last opened level are still analysed;
                        # archives below it are counted but not opened.
                        image_findings.extend(self._nested_images(nested, f"{path_name}!/", image_budget))
                        deeper = 0
                        for child in nested_infos:
                            if child.is_dir():
                                continue
                            found = child.filename.lower().endswith((".zip", ".jar"))
                            if not found and not child.flag_bits & 1:
                                try:
                                    with nested.open(child, "r") as child_stream:
                                        found = child_stream.read(4) in {b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"}
                                except (OSError, RuntimeError, zipfile.BadZipFile, NotImplementedError):
                                    continue
                            deeper += found
                        if deeper:
                            findings.append({"path": path_name, "depth": depth + 1, "status": "skipped_depth_limit", "skipped_count": deeper, "depth_limit": self.MAX_NESTED_DEPTH})
                    else:
                        findings.extend(self._nested_archives(nested, f"{path_name}!/", depth + 1, budget, image_findings, image_budget))
            except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError):
                if looks_like_zip or is_named_archive:
                    findings.append({"path": path_name, "depth": depth + 1, "status": "not_readable_or_unsupported"})
        return findings[:500]

    @staticmethod
    def _local_header_consistency(
        path: Path,
        archive: zipfile.ZipFile,
        entries: list[zipfile.ZipInfo],
    ) -> dict[str, Any]:
        """Compare local member headers with central-directory records."""
        mismatches: list[dict[str, Any]] = []
        ranges: list[tuple[int, int, str]] = []
        central_start = int(getattr(archive, "start_dir", path.stat().st_size))
        with path.open("rb") as stream:
            for info in entries:
                if info.is_dir():
                    continue
                offset = int(info.header_offset)
                stream.seek(offset)
                header = stream.read(30)
                if len(header) != 30 or header[:4] != b"PK\x03\x04":
                    mismatches.append({"name": info.filename[:300], "issue": "missing_or_invalid_local_header", "offset": offset})
                    continue
                local_flags = struct.unpack_from("<H", header, 6)[0]
                local_method = struct.unpack_from("<H", header, 8)[0]
                local_crc, local_compressed, local_uncompressed = struct.unpack_from("<III", header, 14)
                name_length, extra_length = struct.unpack_from("<HH", header, 26)
                local_name_raw = stream.read(name_length)
                stream.seek(extra_length, 1)
                if local_flags != info.flag_bits:
                    mismatches.append({"name": info.filename[:300], "issue": "local_central_flags_mismatch", "offset": offset})
                if local_method != info.compress_type:
                    mismatches.append({"name": info.filename[:300], "issue": "local_central_compression_method_mismatch", "offset": offset})
                try:
                    local_name = local_name_raw.decode("utf-8" if local_flags & 0x800 else "cp437")
                except UnicodeDecodeError:
                    local_name = ""
                if local_name and local_name != info.filename:
                    mismatches.append({"name": info.filename[:300], "issue": "local_central_filename_mismatch", "offset": offset})
                # When bit 3 is set, CRC and sizes are stored after the data in
                # a descriptor, so zero placeholders in the local header are valid.
                if not (local_flags & 0x08):
                    if local_crc != info.CRC:
                        mismatches.append({"name": info.filename[:300], "issue": "local_central_crc_mismatch", "offset": offset})
                    if local_compressed != info.compress_size or local_uncompressed != info.file_size:
                        mismatches.append({"name": info.filename[:300], "issue": "local_central_size_mismatch", "offset": offset})
                data_start = offset + 30 + name_length + extra_length
                data_end = data_start + int(info.compress_size)
                if offset < 0 or data_start > central_start or data_end > central_start:
                    mismatches.append({"name": info.filename[:300], "issue": "local_member_outside_data_region", "offset": offset})
                    continue
                ranges.append((offset, data_end, info.filename[:300]))

        ranges.sort()
        previous_end = -1
        previous_name = ""
        for start, end, name in ranges:
            if start < previous_end:
                mismatches.append({"name": name, "issue": "overlapping_local_member_records", "overlaps": previous_name})
            if end > previous_end:
                previous_end = end
                previous_name = name
        return {
            "status": "failed" if mismatches else "passed",
            "mismatch_count": len(mismatches),
            "mismatches": mismatches[:500],
            "checked_local_header_count": len(ranges),
            "note": "Local headers are compared with central-directory records. ZIP64/data-descriptor variants can make some size fields unavailable in local headers.",
        }

    @staticmethod
    def _member_signatures(prefix: bytes) -> list[str]:
        signatures = (
            ("IFSPAYLD", b"IFSPAYLD"),
            ("IFSPENC1", b"IFSPENC1"),
            ("PDF", b"%PDF-"),
            ("ZIP", b"PK\x03\x04"),
            ("PNG", b"\x89PNG\r\n\x1a\n"),
            ("JPEG", b"\xff\xd8\xff"),
            ("ELF", b"\x7fELF"),
            ("MZ", b"MZ"),
            ("OLE_COMPOUND_FILE", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"),
            ("RIFF", b"RIFF"),
        )
        return [label for label, signature in signatures if prefix.startswith(signature)]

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
                embedded_signature_findings: list[dict[str, Any]] = []
                suspicious_members: list[dict[str, Any]] = []
                unusual_timestamps: list[dict[str, Any]] = []
                future_timestamps: list[dict[str, Any]] = []
                high_ratios: list[dict[str, Any]] = []
                symlinks: list[str] = []
                member_signature_budget: dict[str, int | bool] = {"count": 0, "bytes": 0, "limited": False}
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
                    if item.is_dir():
                        record["signature_scan_status"] = "directory"
                    elif item.flag_bits & 1:
                        record["signature_scan_status"] = "skipped_encrypted"
                    else:
                        try:
                            with archive.open(item, "r") as member_stream:
                                signature_types = self._member_signatures(member_stream.read(64))
                            record["signature_scan_status"] = "inspected"
                            record["detected_header_types"] = signature_types
                            member_scan = self._scan_member_signatures(archive, item, member_signature_budget)
                            record["embedded_signature_scan"] = member_scan
                            embedded_matches = member_scan.get("matches", []) if isinstance(member_scan, dict) else []
                            if signature_types or embedded_matches:
                                combined_types = sorted(set(signature_types + [str(match.get("signature")) for match in embedded_matches if isinstance(match, dict)]))
                                embedded_signature_findings.append({
                                    "name": item.filename[:500],
                                    "types": combined_types,
                                    "matches": embedded_matches[:50],
                                    "scan_status": member_scan.get("status"),
                                })
                        except (OSError, RuntimeError, zipfile.BadZipFile, NotImplementedError):
                            record["signature_scan_status"] = "inspection_error"
                    member_records.append(record)
                    if name_flags:
                        suspicious_members.append({"name": item.filename[:500], "findings": name_flags})
                    try:
                        member_date = datetime(*item.date_time)
                        if member_date > datetime.now().replace(microsecond=0):
                            future_timestamps.append({"name": item.filename[:500], "timestamp": member_date.isoformat()})
                    except (ValueError, TypeError):
                        unusual_timestamps.append({"name": item.filename[:500], "timestamp": list(item.date_time)})
                    if item.compress_size and item.file_size > 1_000_000:
                        ratio = item.file_size / item.compress_size
                        if ratio > 100:
                            high_ratios.append({"name": item.filename[:500], "ratio": round(ratio, 2)})
                    unix_mode = (item.external_attr >> 16) & 0xFFFF
                    if stat.S_IFMT(unix_mode) == stat.S_IFLNK:
                        symlinks.append(item.filename[:500])

                crc = self._crc_check(archive, entries)
                local_headers = self._local_header_consistency(carrier_path, archive, entries)
                logical_end = FileDetector.find_zip_logical_end(carrier_path)
                trailing_bytes = max(0, file_size - logical_end) if logical_end is not None else None
                range_report = self._unclaimed_ranges(carrier_path, archive)
                nested_image_findings: list[dict[str, Any]] = []
                nested_image_budget: dict[str, int | bool] = {"count": 0, "bytes": 0, "limited": False}
                nested = self._nested_archives(
                    archive,
                    image_findings=nested_image_findings,
                    image_budget=nested_image_budget,
                )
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
                        "future_timestamps": future_timestamps,
                        "high_compression_ratios": high_ratios,
                        "symbolic_link_members": symlinks,
                        "crc_integrity_check": crc["status"],
                        "crc_checked_member_count": crc["checked_member_count"],
                        "crc_skipped_encrypted_members": crc["skipped_encrypted_members"],
                        "crc_error_members": crc["errors"],
                        "local_header_consistency": local_headers,
                        "trailing_bytes_after_eocd": trailing_bytes,
                        "nested_archive_findings": nested,
                        "nested_image_findings": nested_image_findings[:500],
                        "nested_image_analysis_limited": bool(nested_image_budget["limited"]),
                        "nested_image_analysis_count": int(nested_image_budget["count"]),
                        "nested_image_skipped_count": int(nested_image_budget.get("skipped", 0)),
                        "nested_image_count_limit": self.MAX_NESTED_IMAGE_COUNT,
                        "embedded_signature_findings": embedded_signature_findings,
                        "member_signature_scan_count": int(member_signature_budget["count"]),
                        "member_signature_scan_bytes": int(member_signature_budget["bytes"]),
                        "member_signature_scan_limited": bool(member_signature_budget["limited"]),
                        "members": member_records,
                        **range_report,
                        "notes": [
                            "ZIP member inspection is bounded and does not extract files to disk.",
                            "Encrypted members are listed and excluded from CRC reads; analysis continues for the rest of the archive.",
                            "CRC checks detect accidental corruption but are not cryptographic authenticity checks.",
                            "Nested archive inspection is bounded by depth, per-member size and aggregate byte budgets; skipped entries are reported.",
                            "Image members in the archive and inspected nested archives are analysed by the image plugin under per-image, count and aggregate-byte budgets; skipped candidates are reported.",
                            "Other unencrypted archive members receive a bounded full-content embedded-signature scan; oversized members and budget skips are recorded.",
                        ],
                    },
                }
        except (zipfile.BadZipFile, OSError, RuntimeError) as error:
            raise ValueError(f"Could not safely inspect ZIP archive: {type(error).__name__}: {error}") from error

    def embed(self, carrier_path: Path, payload_path: Path, output_path: Path, password: str | None = None) -> Path:
        return embed_with_processor(ZipPayloadProcessor, carrier_path, payload_path, output_path, password)

    def extract(self, carrier_path: Path, output_dir: Path, password: str | None = None, require_encrypted: bool = False, output_name: str | None = None) -> Path:
        return extract_with_processor(ZipPayloadProcessor, carrier_path, output_dir, password, require_encrypted=require_encrypted, output_name=output_name)
