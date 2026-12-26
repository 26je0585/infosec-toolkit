from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any

from .safe_io import exclusive_binary_file, sanitize_terminal_text


_LABEL_OVERRIDES = {
    "file_name": "File name",
    "file_size_bytes": "File size (bytes)",
    "file_size_kib": "File size (KiB)",
    "standard_deviation": "Standard deviation",
    "dominant_frequency_hz": "Dominant frequency (Hz)",
    "spectral_centroid_hz": "Spectral centroid (Hz)",
    "sample_rate_hz": "Sample rate (Hz)",
    "payload_capacity": "Payload capacity estimate",
}


def humanize(key: str) -> str:
    if key in _LABEL_OVERRIDES:
        return _LABEL_OVERRIDES[key]
    value = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", key)
    value = value.replace("_", " ").replace("-", " ")
    return sanitize_terminal_text(value[:1].upper() + value[1:])


def _format_scalar(value: Any) -> str:
    if value is None:
        return "Not available"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            return "Not available"
        return f"{value:,.6g}"
    if isinstance(value, (int, str)):
        return f"{value:,}" if isinstance(value, int) else sanitize_terminal_text(value)
    return str(value)


def render_report(data: dict[str, Any], title: str = "FORENSIC ANALYSIS REPORT") -> str:
    """Render every report section clearly; large arrays remain in JSON export."""
    lines: list[str] = []
    width = 78
    safe_title = sanitize_terminal_text(title)
    lines.extend(["=" * width, safe_title.center(width), "=" * width, ""])

    def render_mapping(mapping: dict[str, Any], level: int = 0) -> None:
        indent = "  " * level
        scalar_items = [(key, value) for key, value in mapping.items() if not isinstance(value, (dict, list))]
        nested_items = [(key, value) for key, value in mapping.items() if isinstance(value, (dict, list))]
        for key, value in scalar_items:
            lines.append(f"{indent}{humanize(str(key)):<38} {_format_scalar(value)}")
        for key, value in nested_items:
            lines.append("")
            lines.append(f"{indent}{humanize(str(key)).upper()}")
            lines.append(f"{indent}{'-' * min(60, max(12, len(humanize(str(key)))))}")
            if isinstance(value, dict):
                render_mapping(value, level + 1)
            else:
                if not value:
                    lines.append(f"{indent}  (none)")
                elif key == "histogram_256_bins" and len(value) == 256:
                    lines.append(f"{indent}  Bin index : pixel count")
                    for start in range(0, 256, 16):
                        group = value[start:start + 16]
                        cells = "  ".join(f"{start + offset:03d}:{count}" for offset, count in enumerate(group))
                        lines.append(f"{indent}  {cells}")
                elif len(value) > 40 and all(not isinstance(item, (dict, list)) for item in value):
                    lines.append(f"{indent}  {len(value)} values; full data is preserved in the JSON report.")
                else:
                    for index, item in enumerate(value, start=1):
                        if isinstance(item, dict):
                            lines.append(f"{indent}  [{index}]")
                            render_mapping(item, level + 2)
                        else:
                            lines.append(f"{indent}  - {_format_scalar(item)}")

    render_mapping(data)
    lines.extend(["", "=" * width, "END OF REPORT".center(width), "=" * width])
    return "\n".join(lines)


def write_json_report(data: dict[str, Any], path: Path) -> Path:
    path = Path(path)
    content = (json.dumps(data, indent=2, ensure_ascii=False, default=str) + "\n").encode("utf-8")
    with exclusive_binary_file(path) as stream:
        stream.write(content)
    return path


def write_text_report(data: dict[str, Any], path: Path, title: str = "FORENSIC ANALYSIS REPORT") -> Path:
    path = Path(path)
    content = (render_report(data, title=title) + "\n").encode("utf-8")
    with exclusive_binary_file(path) as stream:
        stream.write(content)
    return path
