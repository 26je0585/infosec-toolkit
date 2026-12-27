from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any


SUPPORTED_IMAGE_FORMATS = {"png", "bmp", "jpeg", "gif", "tiff", "webp"}
MAX_NESTED_IMAGE_BYTES = 8 * 1024 * 1024


def looks_like_image_prefix(data: bytes) -> bool:
    """Cheap candidate filter; the actual image decoder validates the content."""
    return (
        data.startswith(b"\x89PNG\r\n\x1a\n")
        or data.startswith(b"BM")
        or data.startswith(b"\xff\xd8\xff")
        or data.startswith((b"GIF87a", b"GIF89a"))
        or data.startswith((b"II*\x00", b"MM\x00*", b"II+\x00", b"MM\x00+"))
        or (data.startswith(b"RIFF") and len(data) >= 12 and data[8:12] == b"WEBP")
    )


def _count_scan_items(value: Any, key: str, accepted_types: set[str]) -> int:
    count = 0
    if isinstance(value, dict):
        items = value.get(key)
        if isinstance(items, list):
            if key == "marker_matches":
                count += sum(
                    1 for item in items
                    if isinstance(item, dict)
                    and str(item.get("type", item.get("signature", ""))).upper() in accepted_types
                )
            else:
                count += len(items)
        for child in value.values():
            if isinstance(child, (dict, list, tuple)):
                count += _count_scan_items(child, key, accepted_types)
    elif isinstance(value, (list, tuple)):
        for child in value:
            if isinstance(child, (dict, list, tuple)):
                count += _count_scan_items(child, key, accepted_types)
    return count


def analyze_nested_image_bytes(data: bytes, member_name: str) -> dict[str, Any] | None:
    """Run the normal image analyzer against bounded bytes held inside a container.

    The member name is reported only as metadata. The content is written to a
    private temporary directory using a generated filename, never extracted to
    the archive's requested path.
    """
    if not isinstance(data, bytes) or not looks_like_image_prefix(data[:16]):
        return None
    if len(data) > MAX_NESTED_IMAGE_BYTES:
        return {
            "member": str(member_name)[:500],
            "status": "skipped_member_size_limit",
            "size_bytes": len(data),
            "limit_bytes": MAX_NESTED_IMAGE_BYTES,
        }

    try:
        from PIL import Image

        from ..plugins.image.plugin import ImagePlugin

        with TemporaryDirectory(prefix="infosec-nested-image-") as temporary:
            path = Path(temporary) / "embedded-image.bin"
            path.write_bytes(data)
            # Pillow's decoded format is authoritative; the container member's
            # extension is deliberately ignored.
            with Image.open(path) as image:
                detected_format = (image.format or "").lower()
            if detected_format not in SUPPORTED_IMAGE_FORMATS:
                return {
                    "member": str(member_name)[:500],
                    "status": "signature_candidate_not_valid_image",
                    "size_bytes": len(data),
                }
            report = ImagePlugin().analyze(path)

        accepted = {"IFSPAYLD", "IFSPENC1"}
        marker_count = _count_scan_items(report.get("lsb_stream_scan", {}), "marker_matches", accepted)
        signature_count = _count_scan_items(report.get("lsb_stream_scan", {}), "signature_matches", set())
        structure = report.get("structure_analysis", {})
        warnings = structure.get("warnings", []) if isinstance(structure, dict) else []
        return {
            "member": str(member_name)[:500],
            "status": "analysed",
            "format": detected_format,
            "size_bytes": len(data),
            "width": report.get("width"),
            "height": report.get("height"),
            "frame_count": report.get("frame_count", 1),
            "toolkit_payload_marker_count": marker_count + (1 if report.get("protected_payload_locator") else 0),
            "protected_payload_locator": bool(report.get("protected_payload_locator")),
            "embedded_signature_indicator_count": signature_count,
            "structure_warning_count": len(warnings) if isinstance(warnings, list) else 0,
            "structure_warnings": [str(item)[:300] for item in warnings[:5]] if isinstance(warnings, list) else [],
        }
    except Exception as error:
        return {
            "member": str(member_name)[:500],
            "status": "analysis_error",
            "size_bytes": len(data),
            "error_type": type(error).__name__,
            "message": str(error)[:300],
        }
