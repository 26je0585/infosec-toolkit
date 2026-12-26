from __future__ import annotations

import json
import math
import re
import sys
from pathlib import Path
from typing import Any

from .safe_io import exclusive_binary_file, sanitize_terminal_text


def humanize(key: str) -> str:
    value = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", key)
    value = value.replace("_", " ").replace("-", " ")
    return sanitize_terminal_text(value[:1].upper() + value[1:])


def _scalar(value: Any) -> str:
    if value is None:
        return "Not available"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, float):
        if not math.isfinite(value):
            return "Not available"
        return f"{value:,.4g}"
    if isinstance(value, int):
        return f"{value:,}"
    if isinstance(value, str):
        return sanitize_terminal_text(value)
    return sanitize_terminal_text(str(value))


def _format_size(value: Any) -> str:
    try:
        size = float(value)
    except (TypeError, ValueError):
        return "Not available"
    units = ("B", "KB", "MB", "GB", "TB")
    for unit in units:
        if size < 1024 or unit == units[-1]:
            return f"{size:,.1f} {unit}" if unit != "B" else f"{int(size):,} B"
        size /= 1024
    return f"{size:,.1f} TB"


def _first(mapping: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return None


def _scan_findings(scan: Any) -> tuple[int, int, int]:
    """Return signature, toolkit-marker and printable-run counts in scan data."""
    if not isinstance(scan, dict):
        return 0, 0, 0
    signatures = scan.get("signature_matches", scan.get("embedded_signatures", []))
    markers = scan.get("marker_matches", [])
    marker_count = len(markers) if isinstance(markers, list) else 0
    if marker_count == 0 and isinstance(signatures, list):
        marker_count = sum(
            1 for item in signatures
            if isinstance(item, dict)
            and str(item.get("type", item.get("signature", item.get("marker", "")))).upper()
            in {"IFSPAYLD", "IFSPENC1"}
        )
    strings = scan.get("printable_runs", scan.get("candidate_printable_strings", []))
    return (
        len(signatures) if isinstance(signatures, list) else 0,
        marker_count,
        len(strings) if isinstance(strings, list) else 0,
    )


def _nested_scan_findings(scan: Any) -> tuple[int, int, int]:
    """Aggregate direct and channel/order scan results without dumping raw data."""
    if not isinstance(scan, dict):
        return 0, 0, 0
    totals = [0, 0, 0]

    def collect(value: Any) -> None:
        if not isinstance(value, dict):
            return
        direct = _scan_findings(value)
        for index, count in enumerate(direct):
            totals[index] += count
        for key, child in value.items():
            if key in {"channels", "interleaved_orders", "higher_bit_plane_scans", "msb_first", "lsb_first"} and isinstance(child, dict):
                for nested in child.values():
                    collect(nested)

    collect(scan)
    return tuple(totals)


def _review_points(data: dict[str, Any]) -> list[tuple[str, str]]:
    """Build concise, human-actionable review points from structured findings."""
    points: list[tuple[str, str]] = []
    fmt = str(data.get("format", "")).lower()
    is_video = data.get("media_type") == "video" or fmt in {"mp4", "mov", "mkv", "webm", "avi", "video"}

    for note in data.get("notes", []) if isinstance(data.get("notes"), list) else []:
        if isinstance(note, str) and any(token in note.lower() for token in ("error", "could not", "skipped", "limited", "not available")):
            points.append(("INFO", note))

    if fmt in {"png", "bmp", "jpeg", "jpg"}:
        structure = data.get("structure_analysis", {})
        for warning in structure.get("warnings", []) if isinstance(structure, dict) else []:
            points.append(("REVIEW", str(warning)))
        scan = data.get("lsb_stream_scan", {})
        signature_count, marker_count, string_count = _nested_scan_findings(scan)
        if marker_count:
            points.append(("REVIEW", f"Found {marker_count} toolkit payload marker(s) in image LSB streams."))
        elif signature_count:
            points.append(("REVIEW", f"Found {signature_count} recognizable file-signature indicator(s) in image LSB streams."))
        if string_count:
            points.append(("REVIEW", f"Found {string_count} printable text sequence(s) in image LSB streams."))
        capacity = data.get("payload_capacity", {})
        if isinstance(capacity, dict) and capacity.get("maximum_payload_bytes_for_example_filename") is not None:
            points.append(("INFO", f"Estimated image payload capacity: {_format_size(capacity['maximum_payload_bytes_for_example_filename'])} for the example filename."))
        if data.get("has_transparency"):
            points.append(("INFO", "Transparency channel detected; alpha-plane inspection is available as an optional export."))

    elif fmt == "wav":
        signal = data.get("signal_analysis", {})
        for warning in signal.get("warnings", []) if isinstance(signal, dict) else []:
            points.append(("REVIEW", str(warning)))
        signature_count, marker_count, string_count = _nested_scan_findings(signal.get("interleaved_stream_scan", {}) if isinstance(signal, dict) else {})
        channels = signal.get("channels", {}) if isinstance(signal, dict) else {}
        for channel_name, channel in channels.items() if isinstance(channels, dict) else []:
            direct = channel.get("lsb_stream_scan", {}) if isinstance(channel, dict) else {}
            channel_signatures, channel_markers, channel_strings = _scan_findings(direct)
            signature_count += channel_signatures
            marker_count += channel_markers
            string_count += channel_strings
        if marker_count:
            points.append(("REVIEW", f"Found {marker_count} toolkit payload marker(s) in audio LSB streams."))
        elif signature_count:
            points.append(("REVIEW", f"Found {signature_count} recognizable file-signature indicator(s) in audio LSB streams."))
        if string_count:
            points.append(("REVIEW", f"Found {string_count} printable text sequence(s) in audio LSB streams."))
        relationships = signal.get("channel_relationships", {}) if isinstance(signal, dict) else {}
        if isinstance(relationships, dict):
            for warning in relationships.get("warnings", []):
                points.append(("INFO", str(warning)))
        if signal.get("analysis_truncated") if isinstance(signal, dict) else False:
            points.append(("INFO", "Signal analysis used a bounded sample; complete file metadata is still reported."))

    elif is_video:
        video = data.get("video", {})
        for warning in video.get("warnings", []) if isinstance(video, dict) else []:
            points.append(("REVIEW", str(warning)))
        scan = video.get("lsb_scan", {}) if isinstance(video, dict) else {}
        markers = scan.get("marker_matches", []) if isinstance(scan, dict) else []
        if markers:
            points.append(("REVIEW", f"Found {len(markers)} recognizable marker(s) in sampled video-frame LSB streams."))
        audio = video.get("audio_stream", {}) if isinstance(video, dict) else {}
        if isinstance(audio, dict) and audio.get("present") is None:
            points.append(("INFO", "Audio-stream analysis was unavailable; video-frame analysis completed separately."))
        limits = video.get("analysis_limits", {}) if isinstance(video, dict) else {}
        if isinstance(limits, dict) and limits.get("frame_analysis_truncated"):
            points.append(("INFO", "Frame analysis was bounded to the configured sample limit."))

    elif fmt in {"txt", "pdf", "docx"}:
        document = data.get("document", {})
        analysis = document.get("text_analysis", {}) if isinstance(document, dict) else {}
        if isinstance(analysis, dict):
            for key, label in (
                ("zero_width_character_count", "zero-width character(s)"),
                ("bidi_control_character_count", "bidirectional control character(s)"),
                ("confusable_lookalike_count", "confusable lookalike character(s)"),
                ("mixed_script_token_count", "mixed-script token(s)"),
                ("nonstandard_control_character_count", "nonstandard control character(s)"),
            ):
                value = int(analysis.get(key, 0) or 0)
                if value:
                    points.append(("REVIEW", f"Found {value:,} {label}. Review the affected text locations."))
        for key, label in (
            ("hidden_text_character_count", "hidden text character(s)"),
            ("white_text_run_count", "white-text run(s)"),
            ("white_text_operator_count", "white-text operator indicator(s)"),
            ("off_page_text_indicator_count", "off-page text indicator(s)"),
            ("javascript_action_count", "JavaScript action(s)"),
        ):
            value = int(document.get(key, 0) or 0) if isinstance(document, dict) else 0
            if value:
                points.append(("REVIEW", f"Found {value:,} {label}. Inspect the detailed report."))
        by_part = document.get("text_analysis_by_part", {}) if isinstance(document, dict) else {}
        part_hits = []
        if isinstance(by_part, dict):
            for part_name, part_result in by_part.items():
                if isinstance(part_result, dict) and any(int(part_result.get(key, 0) or 0) for key in ("zero_width_character_count", "bidi_control_character_count", "confusable_lookalike_count", "mixed_script_token_count")):
                    part_hits.append(str(part_name))
        if part_hits:
            points.append(("REVIEW", "Unicode indicators appear in: " + ", ".join(part_hits[:5]) + "."))
        if document.get("analysis_limited") if isinstance(document, dict) else False:
            points.append(("INFO", "Analysis was limited by configured safety bounds."))

    elif fmt == "zip":
        archive = data.get("archive", {})
        if isinstance(archive, dict):
            local_consistency = archive.get("local_header_consistency", {})
            if isinstance(local_consistency, dict) and local_consistency.get("status") == "failed":
                points.append(("REVIEW", f"Found {int(local_consistency.get('mismatch_count', 0)):,} local-header/central-directory inconsistency indicator(s)."))
            if archive.get("crc_integrity_check") == "failed":
                points.append(("REVIEW", "At least one archive member failed its CRC integrity check."))
            elif archive.get("crc_integrity_check") == "partial":
                points.append(("INFO", "Some encrypted or unsupported members were excluded from CRC testing."))
            for key, label in (
                ("suspicious_member_names", "suspicious archive member name(s)"),
                ("duplicate_member_names", "duplicate archive member name(s)"),
                ("nested_archive_findings", "nested archive finding(s)"),
                ("future_timestamps", "future-dated member(s)"),
                ("unusual_timestamps", "unusual member timestamp(s)"),
                ("unclaimed_byte_ranges", "unclaimed byte range(s)"),
            ):
                value = archive.get(key, [])
                if value:
                    points.append(("REVIEW", f"Found {len(value):,} {label}."))

    if not points:
        points.append(("OK", "No notable indicators were returned by the enabled checks."))

    result: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for severity, message in points:
        clean = sanitize_terminal_text(message).replace("\n", " ")
        item = (severity, clean)
        if item not in seen:
            result.append(item)
            seen.add(item)
        if len(result) >= 8:
            break
    return result


def build_compact_summary(data: dict[str, Any]) -> dict[str, Any]:
    raw_format = str(data.get("format", "unknown")).lower()
    fmt = raw_format.upper()
    is_video = data.get("media_type") == "video" or raw_format in {"mp4", "mov", "mkv", "webm", "avi", "video"}
    summary: list[tuple[str, str]] = []
    size = _format_size(data.get("file_size_bytes"))
    summary.extend([("Format", fmt), ("File size", size)])

    if fmt in {"PNG", "BMP", "JPEG", "JPG"}:
        width, height = data.get("width"), data.get("height")
        if width and height:
            summary.append(("Dimensions", f"{int(width):,} × {int(height):,} px"))
            summary.append(("Resolution", f"{int(width) * int(height):,} pixels"))
        summary.append(("Colour mode", _scalar(data.get("original_mode", data.get("analysis_mode")))))
        summary.append(("Transparency", "Present" if data.get("has_transparency") else "None detected"))
        summary.append(("Frames", _scalar(data.get("frame_count", 1))))
        capacity = data.get("payload_capacity")
        if isinstance(capacity, dict):
            summary.append(("Payload capacity", _format_size(capacity.get("maximum_payload_bytes_for_example_filename", capacity.get("available_bytes")))))
        colors = data.get("color_analysis", {})
        if isinstance(colors, dict) and colors.get("unique_rgb_color_count") is not None:
            summary.append(("Unique colours", _scalar(colors.get("unique_rgb_color_count"))))

    elif fmt == "WAV":
        audio = data.get("audio", {})
        if isinstance(audio, dict):
            summary.extend([
                ("Duration", f"{_scalar(audio.get('duration_seconds'))} s"),
                ("Sample rate", f"{_scalar(audio.get('sample_rate_hz'))} Hz"),
                ("Channels", _scalar(audio.get("channel_count"))),
                ("Bit depth", f"{_scalar(audio.get('sample_width_bits'))}-bit PCM"),
            ])
        signal = data.get("signal_analysis", {})
        channels = signal.get("channels", {}) if isinstance(signal, dict) else {}
        freq_values = [c.get("dominant_frequency_hz") for c in channels.values() if isinstance(c, dict) and c.get("dominant_frequency_hz")]
        if freq_values:
            summary.append(("Dominant frequency", f"{min(freq_values):,.1f}–{max(freq_values):,.1f} Hz" if len(freq_values) > 1 else f"{freq_values[0]:,.1f} Hz"))
        if isinstance(signal, dict):
            summary.append(("Analysis sample", "Bounded sample" if signal.get("analysis_truncated") else "Complete"))
            channel_values = [value for value in channels.values() if isinstance(value, dict)] if isinstance(channels, dict) else []
            if channel_values:
                peak = max((float(value.get("normalized_peak_amplitude") or 0) for value in channel_values), default=0.0)
                clipping = sum(int(value.get("samples_at_full_scale") or 0) for value in channel_values)
                summary.append(("Peak level", f"{peak * 100:.1f}% of full scale"))
                summary.append(("Clipped samples", _scalar(clipping)))

    elif is_video:
        video = data.get("video", {})
        if isinstance(video, dict):
            w, h = video.get("width"), video.get("height")
            if w and h:
                summary.append(("Resolution", f"{int(w):,} × {int(h):,} px"))
            summary.extend([
                ("Duration", f"{_scalar(video.get('duration_seconds'))} s"),
                ("Frame rate", f"{_scalar(video.get('frame_rate_fps'))} fps"),
                ("Frames", _scalar(video.get("frame_count"))),
                ("Video codec", _scalar(video.get("video_codec"))),
                ("Audio stream", "Present" if video.get("audio_stream_present") else "Not detected"),
                ("Frames sampled", _scalar(video.get("sampled_frame_count"))),
                ("Estimated payload capacity", _format_size(video.get("payload_capacity_estimate_bytes"))),
            ])

    elif fmt in {"TXT", "PDF", "DOCX"}:
        doc = data.get("document", {})
        if isinstance(doc, dict):
            for key, label in (("page_count", "Pages"), ("paragraph_count", "Paragraphs"), ("table_count", "Tables"), ("comment_count", "Comments"), ("attachment_names", "Attachments")):
                if key in doc:
                    value = len(doc[key]) if isinstance(doc[key], list) else doc[key]
                    summary.append((label, _scalar(value)))
            analysis = doc.get("text_analysis", {})
            if isinstance(analysis, dict):
                summary.append(("Text characters", _scalar(analysis.get("character_count"))))

    elif fmt == "ZIP":
        archive = data.get("archive", {})
        if isinstance(archive, dict):
            summary.extend([
                ("Members", _scalar(archive.get("member_count"))),
                ("Expanded size", _format_size(archive.get("total_uncompressed_bytes"))),
                ("CRC check", _scalar(archive.get("crc_integrity_check"))),
            ])

    detail_notes: list[str] = []
    channels = data.get("channels", {})
    if isinstance(channels, dict) and any(
        isinstance(value, dict) and "histogram_256_bins" in value
        for value in channels.values()
    ):
        detail_notes.append("Per-channel histograms and full pixel metrics are available in the JSON report.")
    if is_video:
        video = data.get("video", {})
        if isinstance(video, dict) and video.get("analysis_limits"):
            detail_notes.append("Frame-level samples and stream measurements are bounded; see JSON for technical detail.")

    return {
        "file_name": sanitize_terminal_text(data.get("file_name", "Unknown file")),
        "format": fmt,
        "summary": summary,
        "review_points": _review_points(data),
        "notes": (
            [sanitize_terminal_text(v) for v in data.get("analysis_notes", []) if isinstance(v, str)][:3]
            + detail_notes
        )[:4],
    }


def render_report(data: dict[str, Any], title: str = "FORENSIC ANALYSIS REPORT") -> str:
    """Render a compact report suitable for people; full findings remain in JSON."""
    summary = build_compact_summary(data)
    lines = [title.upper(), "=" * min(72, max(24, len(title))), ""]
    lines.append(f"File name  {summary['file_name']}")
    lines.append("")
    label_width = max((len(k) for k, _ in summary["summary"]), default=12)
    for key, value in summary["summary"]:
        lines.append(f"{key:<{label_width}}  {value}")
    lines.extend(["", "REVIEW POINTS", "--------------"])
    for severity, message in summary["review_points"]:
        lines.append(f"[{severity}] {message}")
    if summary["notes"]:
        lines.extend(["", "NOTES"])
        lines.extend(f"- {note}" for note in summary["notes"])
    lines.extend(["", "Indicators guide review; they are not proof of concealment or tampering."])
    return "\n".join(lines)


def print_compact_report(data: dict[str, Any], title: str = "FORENSIC ANALYSIS") -> None:
    """Print a visually structured, compact terminal report with Rich when available."""
    summary = build_compact_summary(data)
    try:
        from rich import box
        from rich.console import Console
        from rich.panel import Panel
        from rich.table import Table
        from rich.text import Text

        console = Console(file=sys.stdout, highlight=False, soft_wrap=True)
        table = Table(box=box.SIMPLE_HEAVY, show_header=False, expand=False, pad_edge=False)
        table.add_column("Field", style="bold cyan", no_wrap=True)
        table.add_column("Value", overflow="fold")
        for key, value in summary["summary"]:
            table.add_row(key, value)

        review = Table(box=box.SIMPLE, show_header=True, expand=True, pad_edge=False)
        review.add_column("Level", width=9, no_wrap=True)
        review.add_column("Finding", overflow="fold")
        colors = {"OK": "green", "INFO": "cyan", "REVIEW": "yellow"}
        for severity, message in summary["review_points"]:
            color = colors.get(severity, "white")
            review.add_row(f"[{color}]{severity}[/{color}]", message)

        console.print(Panel(Text(summary["file_name"], style="bold white"), title=f"[bold cyan]{title}[/bold cyan]", subtitle=f"[dim]{summary['format']}[/dim]", border_style="cyan", expand=False))
        console.print(table)
        console.print(Panel(review, title="[bold]Review points[/bold]", border_style="yellow" if any(level == "REVIEW" for level, _ in summary["review_points"]) else "green", expand=True))
        console.print("[dim]Indicators guide human review; they are not proof of concealment or tampering.[/dim]")
    except ImportError:
        print(render_report(data, title=title))


def render_full_report(data: dict[str, Any], title: str = "FULL FORENSIC REPORT") -> str:
    """Render all raw fields for technical review; use --report for complete JSON."""
    lines = [title, "=" * len(title)]
    def walk(value: Any, prefix: str = "") -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                walk(child, f"{prefix}{humanize(str(key))}: ")
        elif isinstance(value, list):
            lines.append(f"{prefix}{len(value)} item(s)")
        else:
            lines.append(f"{prefix}{_scalar(value)}")
    walk(data)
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
