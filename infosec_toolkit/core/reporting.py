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


def _flag_candidates(data: Any) -> list[str]:
    """Find explicit FLAG{...} strings in report text and metadata fields."""
    pattern = re.compile(r"FLAG\{[^{}\r\n]{1,200}\}", re.IGNORECASE)
    found: list[str] = []
    seen: set[str] = set()
    visited = 0

    def visit(value: Any) -> None:
        nonlocal visited
        if visited >= 50_000:
            return
        visited += 1
        if isinstance(value, str):
            for match in pattern.findall(value):
                candidate = sanitize_terminal_text(match)
                if candidate not in seen:
                    seen.add(candidate)
                    found.append(candidate)
        elif isinstance(value, dict):
            for child in value.values():
                visit(child)
        elif isinstance(value, (list, tuple)):
            for child in value:
                visit(child)

    visit(data)
    return found[:20]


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
    """Aggregate scan leaves at every nesting level without losing order views.

    The scan schema intentionally nests channel/order names (for example
    ``interleaved_orders -> RGB -> msb_first``).  Recurse into each dictionary
    itself, not only its values: the latter skips the actual scan-result node
    and silently discards its marker/signature lists.
    """
    totals = [0, 0, 0]

    def collect(value: Any) -> None:
        if isinstance(value, dict):
            direct = _scan_findings(value)
            for index, count in enumerate(direct):
                totals[index] += count
            for child in value.values():
                if isinstance(child, (dict, list, tuple)):
                    collect(child)
        elif isinstance(value, (list, tuple)):
            for child in value:
                if isinstance(child, (dict, list, tuple)):
                    collect(child)

    collect(scan)
    return tuple(totals)


def _review_points(data: dict[str, Any]) -> list[tuple[str, str]]:
    """Build concise, human-actionable review points from structured findings."""
    points: list[tuple[str, str]] = []
    # A plugin can contribute user-visible findings without modifying this
    # central formatter. Accept either (severity, message) pairs or objects.
    plugin_findings = data.get("review_points", [])
    if isinstance(plugin_findings, list):
        for finding in plugin_findings[:20]:
            if isinstance(finding, dict):
                severity = str(finding.get("severity", "REVIEW")).upper()
                message = finding.get("message")
            elif isinstance(finding, (tuple, list)) and len(finding) >= 2:
                severity, message = str(finding[0]).upper(), finding[1]
            else:
                continue
            if severity in {"REVIEW", "INFO", "OK"} and isinstance(message, str) and message.strip():
                points.append((severity, sanitize_terminal_text(message)))

    if data.get("protected_payload_locator"):
        points.append(("REVIEW", "A password-protected toolkit payload locator is present in the image. Its content was not decrypted or inspected."))
    frame_info = data.get("frame_analysis")
    if isinstance(frame_info, dict):
        flagged = [str(f["frame_number"]) for f in frame_info.get("frames", []) if f.get("frame_number", 1) > 1 and f.get("lsb_signature_types")]
        if flagged:
            points.append(("REVIEW", "LSB file signatures or payload markers found in frame(s): " + ", ".join(flagged[:8]) + "."))
        if frame_info.get("frames_skipped"):
            points.append(("INFO", f"{frame_info['frames_skipped']:,} of {frame_info['frames_total']:,} image frames were skipped by the analysis budget."))

    fmt = str(data.get("format", "")).lower()
    is_video = data.get("media_type") == "video" or fmt in {"mp4", "mov", "mkv", "webm", "avi", "video"}

    # The CLI appends generic header/container analysis after the format plugin
    # runs.  Surface those findings in the same report as plugin-specific data.
    header = data.get("header_analysis", {})
    if isinstance(header, dict):
        appended = header.get("appended_data", {})
        if isinstance(appended, dict):
            if appended.get("detected") is True:
                appended_bytes = appended.get("appended_bytes")
                suffix = f" ({_format_size(appended_bytes)})" if isinstance(appended_bytes, (int, float)) else ""
                method = appended.get("method")
                detail = f" ({method})" if isinstance(method, str) and method else ""
                note = str(appended.get("note") or "Inspect the trailing content.")
                points.append(("REVIEW", f"Appended data detected{suffix}{detail}. {note}"))
                preview = appended.get("text_preview")
                if isinstance(preview, str) and preview.strip():
                    offset = appended.get("offset_bytes")
                    offset_note = f" at byte offset {offset:,}" if isinstance(offset, int) else ""
                    points.append(("REVIEW", f"Readable appended text{offset_note}: {preview}"))
            elif appended.get("checked") is False:
                points.append(("INFO", "Appended-data check was not performed: " + str(appended.get("note", "no supported end-marker check is available."))))
            elif appended.get("detected") is None and appended.get("checked") is True:
                points.append(("INFO", "Appended-data check was inconclusive: " + str(appended.get("note", "the end marker could not be confirmed."))))

        size_check = header.get("container_size_check", {})
        if isinstance(size_check, dict) and size_check.get("status") in {"extra_bytes_after_declared_container", "declared_size_exceeds_actual_file"}:
            points.append(("REVIEW", "Container size fields do not agree with the actual file length."))

        signature_scan = header.get("embedded_signature_scan", {})
        matches = signature_scan.get("matches", []) if isinstance(signature_scan, dict) else []
        if isinstance(matches, list):
            attached = [m for m in matches if isinstance(m, dict) and m.get("inside_pdf_attachment")]
            matches = [m for m in matches if m not in attached]
            if attached:
                points.append(("INFO", f"{len(attached):,} file signature(s) lie inside PDF attachment data; see the attachment details."))
        if isinstance(matches, list) and matches:
            labels = sorted({str(item.get("signature", "unknown signature")) for item in matches if isinstance(item, dict)})
            preview = ", ".join(labels[:3])
            remainder = f" and {len(labels) - 3} more type(s)" if len(labels) > 3 else ""
            points.append(("REVIEW", f"Found {len(matches):,} embedded file-signature indicator(s): {preview}{remainder}."))
        if isinstance(signature_scan, dict) and signature_scan.get("performed") is False:
            points.append(("INFO", str(signature_scan.get("note", "Embedded-signature scan was not performed."))))

    structure = data.get("structure_analysis", {})
    if isinstance(structure, dict):
        structure_warnings = structure.get("warnings", [])
        for warning in structure_warnings[:4] if isinstance(structure_warnings, list) else []:
            points.append(("REVIEW", str(warning)))
        if structure.get("appended_data_detected") is True and not (
            isinstance(header, dict)
            and isinstance(header.get("appended_data"), dict)
            and header["appended_data"].get("detected") is True
        ):
            trailing = structure.get("trailing_bytes_after_iend", structure.get("trailing_bytes_after_eoi"))
            suffix = f" ({_format_size(trailing)})" if isinstance(trailing, (int, float)) else ""
            points.append(("REVIEW", f"Appended data detected in the image container{suffix}."))

    metadata = data.get("external_metadata", {})
    if isinstance(metadata, dict):
        if metadata.get("available") is False:
            points.append(("INFO", "ExifTool metadata inspection was not run because ExifTool is not installed."))
        elif metadata.get("status") not in {None, "completed"}:
            points.append(("INFO", "ExifTool metadata inspection did not complete: " + str(metadata.get("message", metadata.get("status")))))

    for note in data.get("notes", []) if isinstance(data.get("notes"), list) else []:
        if isinstance(note, str) and any(token in note.lower() for token in ("error", "could not", "skipped", "limited", "not available")):
            points.append(("INFO", note))

    if fmt in {"png", "bmp", "jpeg", "jpg", "gif", "tiff", "webp"}:
        structure = data.get("structure_analysis", {})
        for warning in structure.get("warnings", []) if isinstance(structure, dict) else []:
            points.append(("REVIEW", str(warning)))
        scan = data.get("lsb_stream_scan", {})
        signature_count, marker_count, string_count = _nested_scan_findings(scan)
        # Lossy JPEG pixels do not preserve hidden LSB data, so chance text or
        # signature hits there are reported without raising a review.
        level = "INFO" if fmt == "jpeg" else "REVIEW"
        suffix = " Likely JPEG compression noise." if fmt == "jpeg" else ""
        if marker_count:
            points.append(("REVIEW", f"Found {marker_count} toolkit payload marker(s) in image LSB streams."))
        elif signature_count:
            points.append((level, f"Found {signature_count} recognizable file-signature indicator(s) in image LSB streams." + suffix))
        if string_count:
            points.append((level, f"Found {string_count} printable text sequence(s) in image LSB streams." + suffix))
        capacity = data.get("payload_capacity", {})
        if isinstance(capacity, dict):
            maximum_capacity = capacity.get("maximum_payload_bytes_for_example_filename")
            if maximum_capacity is not None:
                points.append(("INFO", f"Estimated image payload capacity: {_format_size(maximum_capacity)} for the example filename."))
            elif capacity.get("can_fit_empty_payload_package") is False:
                points.append(("INFO", "Image is too small for the payload header and filename; no usable payload capacity."))
        if data.get("has_transparency"):
            points.append(("INFO", "Transparency channel detected; alpha-plane inspection is available as an optional export."))
        channels = data.get("channels", {})
        if isinstance(channels, dict):
            statistical_candidates = []
            for channel_name, metrics in channels.items():
                chi = metrics.get("lsb_pair_chi_square", {}) if isinstance(metrics, dict) else {}
                if isinstance(chi, dict) and int(chi.get("sample_count", 0) or 0) >= 10_000 and float(chi.get("p_value") or 0.0) >= 0.99:
                    statistical_candidates.append(f"{channel_name} (p={float(chi['p_value']):.3f})")
            if statistical_candidates:
                points.append(("INFO", "LSB pair chi-square shows possible even/odd equalisation in " + ", ".join(statistical_candidates[:3]) + "; review as a statistical lead, not proof."))
        if isinstance(channels, dict):
            nonstandard = [name for name, metrics in channels.items() if isinstance(metrics, dict) and metrics.get("lsb_analysis", {}).get("one_percentage") is not None]
            if nonstandard:
                points.append(("INFO", f"Per-channel pixel statistics and bit-plane metrics are available for {', '.join(nonstandard)}."))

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
        if isinstance(signal, dict):
            channels = signal.get("channels", {})
            echoes: dict[float, list] = {}
            segments: list[str] = []
            reversals: list[str] = []
            for name, channel in channels.items() if isinstance(channels, dict) else []:
                if not isinstance(channel, dict):
                    continue
                for item in channel.get("autocorrelation", {}).get("echo_evidence", []):
                    echoes.setdefault(round(float(item["lag_ms"]), 1), []).append((name, item))
                forensic = channel.get("additional_forensics", {})
                for item in forensic.get("windowed_noise_floor", {}).get("noisy_segments", []):
                    segments.append(f"{item['start_seconds']:.2f}-{item['end_seconds']:.2f} s")
                for item in forensic.get("phase_discontinuities", {}).get("possible_reversals", []):
                    reversals.append(f"{float(item.get('boundary_seconds', 0)):.2f} s")
            for _, hits in sorted(echoes.items(), key=lambda pair: -max(h[1]["normalized_peak"] for h in pair[1]))[:2]:
                best = max(hits, key=lambda hit: hit[1]["normalized_peak"])[1]
                first = min(h[1]["start_seconds"] for h in hits)
                last = max(h[1]["end_seconds"] for h in hits)
                points.append(("INFO", f"Possible echo or repetition: lag {best['lag_ms']:g} ms, seen between {first:.2f} and {last:.2f} s (peak {best['normalized_peak']:.2f}). Heuristic indicator, not proof."))
            if segments:
                points.append(("INFO", "Noise-like segment(s) that stand out from the recording: " + ", ".join(list(dict.fromkeys(segments))[:4]) + ". Heuristic indicator, not proof."))
            if reversals:
                points.append(("INFO", "Possible phase reversal near " + ", ".join(list(dict.fromkeys(reversals))[:4]) + ". Heuristic indicator, not proof."))
        if signal.get("analysis_truncated") if isinstance(signal, dict) else False:
            points.append(("INFO", "Signal analysis used a bounded sample; complete file metadata is still reported."))

    elif is_video:
        video = data.get("video", {})
        for warning in video.get("warnings", []) if isinstance(video, dict) else []:
            points.append(("REVIEW", str(warning)))
        scan = video.get("lsb_scan", {}) if isinstance(video, dict) else {}
        markers = scan.get("marker_matches", []) if isinstance(scan, dict) else []
        if markers:
            points.append(("REVIEW", f"Found {len(markers)} recognizable marker(s) in analysed video-frame LSB streams."))
        audio = video.get("audio_stream", {}) if isinstance(video, dict) else {}
        if isinstance(audio, dict) and audio.get("present") is None:
            points.append(("INFO", "Audio-stream analysis was unavailable; video-frame analysis completed separately."))
        limits = video.get("analysis_limits", {}) if isinstance(video, dict) else {}
        if isinstance(limits, dict) and limits.get("frame_analysis_truncated"):
            points.append(("INFO", f"Frame analysis covered {video.get('frames_analysed', 0):,} frame(s); {video.get('frames_skipped', 0):,} were skipped by the analysis budget."))
        if isinstance(audio, dict) and audio.get("analysis_truncated"):
            points.append(("INFO", f"Only the first {audio.get('duration_analysed_seconds')} s of audio were analysed; the rest was skipped by the analysis budget."))
        for item in (audio.get("signal_indicators", {}) if isinstance(audio, dict) else {}).get("windowed_noise_floor", {}).get("noisy_segments", [])[:2]:
            points.append(("INFO", f"Noise-like audio segment at {item['start_seconds']:.2f}-{item['end_seconds']:.2f} s. Heuristic indicator, not proof."))

    elif fmt in {"txt", "pdf", "docx"}:
        document = data.get("document", {})
        if isinstance(document, dict) and document.get("appended_zip_detected") is True:
            points.append(("REVIEW", "A ZIP archive is appended after the text content; the leading text and appended archive were treated as separate content."))
        analysis = document.get("text_analysis", {}) if isinstance(document, dict) else {}
        if isinstance(analysis, dict):
            for key, label in (
                ("zero_width_character_count", "zero-width character(s)"),
                ("bidi_control_character_count", "bidirectional control character(s)"),
                ("confusable_lookalike_count", "confusable lookalike character(s)"),
                ("mixed_script_token_count", "mixed-script token(s)"),
                ("nonstandard_control_character_count", "nonstandard control character(s)"),
                ("unusual_whitespace_count", "unusual whitespace character(s)"),
                ("trailing_whitespace_line_count", "line(s) with trailing spaces or tabs"),
                ("repeated_ascii_space_extra_count", "extra repeated spaces"),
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
            ("invisible_text_rendering_mode_count", "invisible-text operator(s) (PDF render mode 3; normal in OCR scans)"),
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
        if isinstance(document, dict):
            structural_indicators = []
            for key, label in (
                ("tracked_deleted_text_character_count", "tracked deleted text character(s)"),
                ("tracked_inserted_text_character_count", "tracked inserted text character(s)"),
                ("comment_count", "comment(s)"),
                ("form_field_count", "PDF form field(s)"),
                ("external_relationship_count", "external relationship(s)"),
                ("file_attachment_annotation_count", "file-attachment annotation(s)"),
            ):
                count = int(document.get(key, 0) or 0)
                if count:
                    structural_indicators.append(f"{count:,} {label}")
            font_summary = document.get("pdf_font_summary", {})
            unembedded_fonts = font_summary.get("unembedded_font_names", []) if isinstance(font_summary, dict) else []
            if unembedded_fonts:
                structural_indicators.append(f"{len(unembedded_fonts):,} unembedded PDF font resource(s)")
            if structural_indicators:
                points.append(("INFO", "Document structure: " + "; ".join(structural_indicators[:5]) + "."))

            annotation_count = int(document.get("annotation_count", 0) or 0)
            annotation_types = document.get("annotation_types", {})
            if annotation_count:
                type_summary = []
                if isinstance(annotation_types, dict):
                    type_summary = [f"{str(name)}: {int(count)}" for name, count in annotation_types.items() if int(count or 0)]
                suffix = " (" + ", ".join(type_summary[:4]) + ")" if type_summary else ""
                points.append(("INFO", f"PDF contains {annotation_count:,} annotation(s){suffix}; inspect their contents and destinations."))

            tiny_pdf_operators = int(document.get("tiny_text_size_operator_count", 0) or 0)
            if tiny_pdf_operators:
                points.append(("REVIEW", f"Found {tiny_pdf_operators:,} PDF text-size operator(s) at or below the tiny-text threshold."))
            tiny_docx_runs = int(document.get("tiny_text_run_count_at_or_below_3pt", 0) or 0)
            if tiny_docx_runs:
                points.append(("REVIEW", f"Found {tiny_docx_runs:,} DOCX text run(s) at or below 3 pt."))

            nested_images = document.get("nested_image_analyses", [])
            if isinstance(nested_images, list):
                analysed_images = [item for item in nested_images if isinstance(item, dict) and item.get("status") == "analysed"]
                marker_images = [item for item in analysed_images if int(item.get("toolkit_payload_marker_count", 0) or 0) > 0]
                if marker_images:
                    points.append(("REVIEW", f"Found toolkit payload marker(s) inside {len(marker_images):,} embedded image(s)."))
                if analysed_images and not marker_images:
                    points.append(("INFO", f"Forensic image analysis completed for {len(analysed_images):,} embedded image(s)."))
                skipped_images = [item for item in nested_images if isinstance(item, dict) and str(item.get("status", "")).startswith("skipped_")]
                if skipped_images or document.get("nested_image_analysis_limited"):
                    total = len(skipped_images) + int(document.get("nested_image_skipped_count", 0) or 0)
                    points.append(("INFO", f"Embedded image analysis was bounded; {total:,} image candidate(s) were skipped by limits."))

            attachment_details = document.get("attachment_details", [])
            if isinstance(attachment_details, list):
                pdf_nested = [item.get("nested_image_analysis") for attachment in attachment_details if isinstance(attachment, dict) for item in attachment.get("items", []) if isinstance(item, dict) and isinstance(item.get("nested_image_analysis"), dict)]
                pdf_markers = [item for item in pdf_nested if item.get("status") == "analysed" and int(item.get("toolkit_payload_marker_count", 0) or 0) > 0]
                if pdf_markers:
                    points.append(("REVIEW", f"Found toolkit payload marker(s) inside {len(pdf_markers):,} PDF attachment image(s)."))

            suspicious_members = document.get("suspicious_zip_member_names", [])
            if suspicious_members:
                points.append(("REVIEW", f"Found {len(suspicious_members):,} suspicious DOCX package member name(s)."))
            if document.get("zip_integrity_error_member"):
                points.append(("REVIEW", "A DOCX package member failed ZIP integrity validation."))
            attachment_names = document.get("attachment_names", [])
            if isinstance(attachment_names, list) and attachment_names:
                toolkit_attachments = [name for name in attachment_names if "infosectoolkitpayload" in str(name).casefold() or str(name).casefold().endswith(".ifspayld")]
                if toolkit_attachments:
                    points.append(("REVIEW", f"Found {len(toolkit_attachments)} Infosec Toolkit payload attachment(s) in the document."))
                else:
                    points.append(("INFO", f"Document contains {len(attachment_names)} embedded attachment name(s); inspect the attachment details."))
            attachment_details = document.get("attachment_details", [])
            if isinstance(attachment_details, list):
                detected_attachment_types = {
                    str(file_type)
                    for attachment in attachment_details if isinstance(attachment, dict)
                    for item in attachment.get("items", []) if isinstance(item, dict)
                    for file_type in item.get("detected_header_types", [])
                }
                if detected_attachment_types.intersection({"IFSPAYLD", "IFSPENC1"}):
                    points.append(("REVIEW", "Found an Infosec Toolkit payload marker inside a PDF attachment."))
                executable_types = detected_attachment_types.intersection({"ELF", "PE", "MZ"})
                if executable_types:
                    points.append(("REVIEW", "A PDF attachment begins with a recognized executable-file signature; inspect it separately."))
            embedded_objects = document.get("embedded_object_names", [])
            if isinstance(embedded_objects, list) and embedded_objects:
                points.append(("REVIEW", f"Found {len(embedded_objects)} embedded Office object(s); inspect their contents separately."))
            unreferenced = document.get("unreferenced_package_members", [])
            if isinstance(unreferenced, list) and unreferenced:
                toolkit_members = [name for name in unreferenced if "infosec" in str(name).casefold() or str(name).casefold().endswith(".ifspayld")]
                if toolkit_members:
                    points.append(("REVIEW", f"Found {len(toolkit_members)} unreferenced toolkit payload member(s) in the document package."))
                elif len(unreferenced) > 0:
                    points.append(("INFO", f"Found {len(unreferenced)} unreferenced DOCX package member(s)."))
            annotation_attachments = document.get("file_attachment_annotation_names", [])
            if isinstance(annotation_attachments, list) and annotation_attachments:
                points.append(("REVIEW", f"Found {len(annotation_attachments)} PDF file-attachment annotation(s)."))
        if document.get("analysis_limited") if isinstance(document, dict) else False:
            points.append(("INFO", "Analysis was limited by configured safety bounds."))

    elif fmt == "zip":
        archive = data.get("archive", {})
        if isinstance(archive, dict):
            local_consistency = archive.get("local_header_consistency", {})
            if isinstance(local_consistency, dict) and local_consistency.get("status") == "failed":
                points.append(("REVIEW", f"Found {int(local_consistency.get('mismatch_count', 0)):,} local-header/central-directory inconsistency indicator(s)."))
            signature_findings = archive.get("embedded_signature_findings", [])
            if isinstance(signature_findings, list) and signature_findings:
                toolkit = [item for item in signature_findings if isinstance(item, dict) and set(item.get("types", [])).intersection({"IFSPAYLD", "IFSPENC1"})]
                executables = [item for item in signature_findings if isinstance(item, dict) and set(item.get("types", [])).intersection({"ELF", "MZ"})]
                embedded_hits = [item for item in signature_findings if isinstance(item, dict) and item.get("matches")]
                leading_only = [item for item in signature_findings if isinstance(item, dict) and not item.get("matches")]
                if toolkit:
                    points.append(("REVIEW", f"Found toolkit payload markers in {len(toolkit):,} archive member(s)."))
                if executables:
                    points.append(("REVIEW", f"Found executable-file signatures in {len(executables):,} archive member(s)."))
                if embedded_hits:
                    points.append(("REVIEW", f"Found validated embedded file-signature indicators inside {len(embedded_hits):,} archive member(s)."))
                if leading_only and not embedded_hits:
                    points.append(("INFO", f"Identified file types from the leading bytes of {len(leading_only):,} archive member(s)."))
            if archive.get("member_signature_scan_limited"):
                points.append(("INFO", "Some archive members were not fully scanned because the embedded-signature byte, count or member-size budget was reached."))
            if archive.get("crc_integrity_check") == "failed":
                points.append(("REVIEW", "At least one archive member failed its CRC integrity check."))
            elif archive.get("crc_integrity_check") == "partial":
                points.append(("INFO", "Some encrypted or unsupported members were excluded from CRC testing."))
            nested_images = archive.get("nested_image_findings", [])
            if isinstance(nested_images, list):
                analysed_images = [item for item in nested_images if isinstance(item, dict) and item.get("status") == "analysed"]
                marker_images = [item for item in analysed_images if int(item.get("toolkit_payload_marker_count", 0) or 0) > 0]
                if marker_images:
                    points.append(("REVIEW", f"Found toolkit payload marker(s) inside {len(marker_images):,} archive image member(s)."))
                elif analysed_images:
                    points.append(("INFO", f"Forensic image analysis completed for {len(analysed_images):,} archive member image(s)."))
                skipped_images = [item for item in nested_images if isinstance(item, dict) and str(item.get("status", "")).startswith("skipped_")]
                total = len(skipped_images) + int(archive.get("nested_image_skipped_count", 0) or 0)
                if total:
                    points.append(("INFO", f"Nested image analysis was bounded; {total:,} image(s) were not analysed (count limit {archive.get('nested_image_count_limit', 32)}, plus size limits)."))
            nested_findings = archive.get("nested_archive_findings", [])
            if isinstance(nested_findings, list):
                skipped_nested = [item for item in nested_findings if isinstance(item, dict) and str(item.get("status", "")).startswith("skipped_")]
                if skipped_nested:
                    total = sum(int(item.get("skipped_count", 1)) for item in skipped_nested)
                    points.append(("INFO", f"Nested archive inspection skipped {total:,} item(s) because a depth, member-size or aggregate-byte limit was reached."))
            inner = [item for item in archive.get("nested_archive_findings", []) if isinstance(item, dict) and item.get("status") == "inspected"]
            if inner:
                points.append(("INFO", f"Inspected {len(inner):,} nested archive(s)."))
            for key, label in (
                ("suspicious_member_names", "suspicious archive member name(s)"),
                ("duplicate_member_names", "duplicate archive member name(s)"),
                ("future_timestamps", "future-dated member(s)"),
                ("unusual_timestamps", "unusual member timestamp(s)"),
                ("unclaimed_byte_ranges", "unclaimed byte range(s)"),
            ):
                value = archive.get(key, [])
                if value:
                    points.append(("REVIEW", f"Found {len(value):,} {label}."))

    if not points:
        points.append(("OK", "No notable indicators were returned by the enabled checks."))

    # Keep the compact display bounded, but preserve actionable REVIEW items
    # ahead of informational coverage notes if many plugins contribute results.
    severity_order = {"REVIEW": 0, "INFO": 1, "OK": 2}
    points.sort(key=lambda item: severity_order.get(item[0], 3))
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


def _coverage_summary(data: dict[str, Any], review_points: list[tuple[str, str]]) -> dict[str, Any]:
    """Describe which major checks ran and which optional checks did not."""
    fmt = str(data.get("format", "unknown")).lower()
    is_video = data.get("media_type") == "video" or fmt in {"mp4", "mov", "mkv", "webm", "avi", "video"}
    checks: list[str] = ["format identification"]
    not_run: list[str] = []
    if fmt in {"png", "bmp", "jpeg", "jpg", "gif", "tiff", "webp"}:
        checks.extend(["metadata", "pixel/channel statistics", "bit planes and LSB streams", "image structure"])
    elif fmt == "wav":
        checks.extend(["PCM validation", "whole-file windowed signal analysis", "LSB streams", "spectral/phase/noise indicators", "RIFF structure"])
    elif fmt in {"txt", "pdf", "docx"}:
        checks.extend(["document metadata and structure", "text/Unicode indicators"])
        document = data.get("document", {})
        if isinstance(document, dict):
            if fmt in {"pdf", "docx"}:
                checks.append("attachments and embedded objects")
            if document.get("analysis_limited"):
                not_run.append("some document checks (configured safety bound reached)")
    elif fmt == "zip":
        checks.extend(["archive structure", "member names and timestamps", "CRC and nested archive checks"])
    elif is_video:
        video = data.get("video", {})
        if isinstance(video, dict) and video.get("frames_analysed") == 0:
            checks.append("container analysis")
            not_run.append("video frame LSB inspection (no frame fitted the analysis budget)")
        else:
            checks.extend(["container and frame analysis", "frame LSB inspection within budget"])
        if isinstance(video, dict) and video.get("audio_stream_present"):
            checks.append("video audio-stream checks")
        elif isinstance(video, dict):
            not_run.append("video audio-stream analysis (no audio stream reported)")
    else:
        checks.append("registered plugin analysis")

    if isinstance(data.get("header_analysis"), dict):
        checks.extend(["header validation", "appended-data check", "embedded-signature scan"])
    else:
        not_run.append("generic header/appended-data/signature checks (not included in this analysis object)")

    metadata = data.get("external_metadata")
    if isinstance(metadata, dict) and metadata.get("available") is False:
        not_run.append("ExifTool (not installed)")
    elif isinstance(metadata, dict) and metadata.get("status") not in {None, "completed"}:
        not_run.append("ExifTool (" + str(metadata.get("status")) + ")")
    elif metadata is None:
        not_run.append("ExifTool (not requested or not included)")
    else:
        checks.append("ExifTool metadata")

    review_count = sum(1 for severity, _ in review_points if severity == "REVIEW")
    if review_count:
        assessment = f"REVIEW: {review_count} indicator(s) need human inspection"
    elif any(severity == "INFO" for severity, _ in review_points):
        assessment = "INFO: No review-level indicators; see notes and coverage limits"
    else:
        assessment = "OK: No notable indicators returned by the enabled checks"
    return {
        "assessment": assessment,
        "checks_run": list(dict.fromkeys(checks)),
        "not_run": list(dict.fromkeys(not_run)),
    }


def build_compact_summary(data: dict[str, Any]) -> dict[str, Any]:
    raw_format = str(data.get("format", "unknown")).lower()
    fmt = raw_format.upper()
    is_video = data.get("media_type") == "video" or raw_format in {"mp4", "mov", "mkv", "webm", "avi", "video"}
    summary: list[tuple[str, str]] = []
    plugin_summary = data.get("report_summary", [])
    if isinstance(plugin_summary, dict):
        plugin_summary = list(plugin_summary.items())
    if isinstance(plugin_summary, list):
        for item in plugin_summary[:8]:
            if isinstance(item, (tuple, list)) and len(item) >= 2:
                key, value = item[0], item[1]
                if isinstance(key, str) and key.strip():
                    summary.append((sanitize_terminal_text(key[:48]), _scalar(value)))
    size = _format_size(data.get("file_size_bytes"))
    summary.extend([("Format", fmt), ("File size", size)])

    if fmt in {"PNG", "BMP", "JPEG", "JPG", "GIF", "TIFF", "WEBP"}:
        width, height = data.get("width"), data.get("height")
        if width and height:
            summary.append(("Dimensions", f"{int(width):,} × {int(height):,} px"))
            summary.append(("Resolution", f"{int(width) * int(height):,} pixels"))
        summary.append(("Colour mode", _scalar(data.get("original_mode", data.get("analysis_mode")))))
        summary.append(("Transparency", "Present" if data.get("has_transparency") else "None detected"))
        summary.append(("Frames", _scalar(data.get("frame_count", 1))))
        capacity = data.get("payload_capacity")
        if isinstance(capacity, dict):
            maximum_capacity = capacity.get("maximum_payload_bytes_for_example_filename")
            if maximum_capacity is not None:
                summary.append(("Payload capacity", _format_size(maximum_capacity)))
            elif capacity.get("can_fit_empty_payload_package") is False:
                summary.append(("Payload capacity", "Too small for package header"))
            else:
                summary.append(("Payload capacity", _format_size(capacity.get("available_bytes"))))
        colors = data.get("color_analysis", {})
        if isinstance(colors, dict) and colors.get("unique_rgb_color_count") is not None:
            summary.append(("Unique colours", _scalar(colors.get("unique_rgb_color_count"))))
        image_metadata = data.get("metadata", {})
        if isinstance(image_metadata, dict):
            info_fields = image_metadata.get("info_fields", {})
            exif_fields = image_metadata.get("exif", {})
            metadata_names = []
            if isinstance(info_fields, dict):
                metadata_names.extend(str(name) for name in info_fields)
            if isinstance(exif_fields, dict):
                metadata_names.extend(str(name) for name in exif_fields)
            if metadata_names or image_metadata.get("icc_profile", {}).get("present"):
                summary.append(("Metadata", ", ".join(metadata_names[:5]) or "ICC profile present"))
        channels = data.get("channels", {})
        if isinstance(channels, dict) and channels:
            channel_summary = []
            for channel_name, metrics in channels.items():
                if isinstance(metrics, dict) and metrics.get("mean") is not None:
                    channel_summary.append(f"{channel_name}: mean {_scalar(metrics.get('mean'))}, range {_scalar(metrics.get('minimum'))}–{_scalar(metrics.get('maximum'))}")
            if channel_summary:
                summary.append(("Channel statistics", "; ".join(channel_summary[:4])))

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
            summary.append(("Analysis coverage", "Sampled/truncated" if signal.get("analysis_truncated") else "Full file (windowed)"))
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
                ("Frames analysed", _scalar(video.get("frames_analysed", video.get("sampled_frame_count")))),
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
            metadata_fields = doc.get("metadata", {})
            if isinstance(metadata_fields, dict) and metadata_fields:
                short_metadata = [f"{str(key)}={_scalar(value)[:80]}" for key, value in list(metadata_fields.items())[:3] if value not in (None, "")]
                if short_metadata:
                    summary.append(("Document metadata", "; ".join(short_metadata)))

    elif fmt == "ZIP":
        archive = data.get("archive", {})
        if isinstance(archive, dict):
            summary.extend([
                ("Members", _scalar(archive.get("member_count"))),
                ("Expanded size", _format_size(archive.get("total_uncompressed_bytes"))),
                ("CRC check", _scalar(archive.get("crc_integrity_check"))),
            ])

    metadata = data.get("external_metadata", {})
    if isinstance(metadata, dict):
        if metadata.get("status") == "completed":
            metadata_values = metadata.get("metadata", {})
            if isinstance(metadata_values, dict):
                summary.append(("ExifTool metadata", f"{len(metadata_values):,} field(s) inspected"))
        elif metadata.get("available") is False:
            summary.append(("ExifTool metadata", "Not installed"))
        else:
            summary.append(("ExifTool metadata", _scalar(metadata.get("status", "Not available"))))

    header = data.get("header_analysis", {})
    if isinstance(header, dict):
        appended = header.get("appended_data", {})
        if isinstance(appended, dict) and appended.get("checked") is True:
            summary.append(("Appended-data check", "Detected" if appended.get("detected") is True else "Not detected" if appended.get("detected") is False else "Inconclusive"))
        signature_scan = header.get("embedded_signature_scan", {})
        if isinstance(signature_scan, dict) and signature_scan.get("performed") is True:
            summary.append(("Embedded signatures", _scalar(signature_scan.get("match_count", len(signature_scan.get("matches", []))))))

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

    review_points = _review_points(data)
    coverage = _coverage_summary(data, review_points)
    return {
        "file_name": sanitize_terminal_text(data.get("file_name", "Unknown file")),
        "format": fmt,
        "flag_candidates": _flag_candidates(data),
        "summary": summary,
        "assessment": coverage["assessment"],
        "checks_run": coverage["checks_run"],
        "not_run": coverage["not_run"],
        "review_points": review_points,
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
    label_width = max((len(k) for k, _ in summary["summary"]), default=12)
    for key, value in summary["summary"]:
        lines.append(f"{key:<{label_width}}  {value}")
    lines.extend(["", "FLAG CANDIDATES", "---------------"])
    if summary["flag_candidates"]:
        lines.extend(f"  {candidate}" for candidate in summary["flag_candidates"])
    else:
        lines.append("No explicit FLAG{...} text was extracted from the analysed fields.")
    lines.extend([
        "",
        f"OVERALL ASSESSMENT  {summary['assessment']}",
        "CHECKS RUN          " + ", ".join(summary["checks_run"]),
    ])
    if summary["not_run"]:
        lines.append("NOT RUN             " + ", ".join(summary["not_run"]))
    lines.extend(["", "Key findings", "------------"])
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
        table.add_row("Overall assessment", summary["assessment"])
        table.add_row("Checks run", ", ".join(summary["checks_run"]))
        if summary["not_run"]:
            table.add_row("Not run", ", ".join(summary["not_run"]))

        review = Table(box=box.SIMPLE, show_header=True, expand=True, pad_edge=False)
        review.add_column("Level", width=9, no_wrap=True)
        review.add_column("Finding", overflow="fold")
        colors = {"OK": "green", "INFO": "cyan", "REVIEW": "yellow"}
        for severity, message in summary["review_points"]:
            color = colors.get(severity, "white")
            review.add_row(f"[{color}]{severity}[/{color}]", message)

        console.print(Panel(Text(summary["file_name"], style="bold white"), title=f"[bold cyan]{title}[/bold cyan]", subtitle=f"[dim]{summary['format']}[/dim]", border_style="cyan", expand=False))
        console.print(table)
        flag_table = Table(box=box.SIMPLE, show_header=False, expand=True, pad_edge=False)
        flag_table.add_column("Flag candidate", style="bold green", overflow="fold")
        if summary["flag_candidates"]:
            for candidate in summary["flag_candidates"]:
                flag_table.add_row(candidate)
        else:
            flag_table.add_row("No explicit FLAG{...} text was extracted from the analysed fields.")
        console.print(Panel(flag_table, title="[bold]Flag candidates[/bold]", border_style="green" if summary["flag_candidates"] else "cyan", expand=True))
        assessment_border = "yellow" if any(level == "REVIEW" for level, _ in summary["review_points"]) else "green"
        console.print(Panel(review, title="[bold]Key findings[/bold]", border_style=assessment_border, expand=True))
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
