from __future__ import annotations

import io
import json
import subprocess
import zipfile
from pathlib import Path

import numpy as np
import pytest
from PIL import Image
from docx import Document
from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject, NameObject

from infosec_toolkit.core.audio_payload import AudioPayloadProcessor
from infosec_toolkit.core.file_detector import FileDetector
from infosec_toolkit.core.image_payload import ImagePayloadProcessor
from infosec_toolkit.core.payload_processor import PayloadProcessor
from infosec_toolkit.core.reporting import build_compact_summary, render_report
from infosec_toolkit.plugins.archive.plugin import ZipArchivePlugin
from infosec_toolkit.plugins.audio.plugin import AudioPlugin
from infosec_toolkit.plugins.document.plugin import DocumentPlugin
from infosec_toolkit.plugins.image.plugin import ImagePlugin


def _make_transparent_png(path: Path, mode: str) -> bytes:
    image = Image.new(mode, (128, 128))
    if mode == "P":
        image.putpalette([component for value in range(256) for component in (value, 255 - value, value // 2)])
        transparency = bytes([255, 0, 128] + [255] * 253)
    elif mode == "L":
        image.putdata([0 if index % 5 == 0 else 100 for index in range(128 * 128)])
        transparency = 0
    else:
        image.putdata([(0, 0, 0) if index % 7 == 0 else (20, 40, 60) for index in range(128 * 128)])
        transparency = (0, 0, 0)
    image.save(path, format="PNG", transparency=transparency)
    with Image.open(path) as saved:
        return saved.convert("RGBA").getchannel("A").tobytes()


@pytest.mark.parametrize("mode", ["P", "L", "RGB"])
def test_png_trns_embed_preserves_alpha_for_all_supported_source_modes(tmp_path: Path, mode: str) -> None:
    carrier = tmp_path / f"transparent_{mode}.png"
    expected_alpha = _make_transparent_png(carrier, mode)
    payload = tmp_path / "payload.txt"
    payload.write_text("tRNS survives conversion", encoding="utf-8")
    output = tmp_path / f"embedded_{mode}.png"

    ImagePayloadProcessor.embed(carrier, payload, output)

    with Image.open(output) as result:
        assert result.mode == "RGBA"
        assert result.getchannel("A").tobytes() == expected_alpha
    recovered = ImagePayloadProcessor.extract(output, tmp_path / f"recovered_{mode}")
    assert recovered.read_bytes() == payload.read_bytes()


def test_large_text_payload_round_trips_with_matching_embed_and_extract_limits(tmp_path: Path) -> None:
    carrier = tmp_path / "carrier.txt"
    payload = tmp_path / "large.bin"
    output = tmp_path / "embedded.txt"
    carrier.write_text("ordinary carrier text\n", encoding="utf-8")
    payload.write_bytes(b"Z" * (1_500_000))

    PayloadProcessor.embed(carrier, payload, output)
    recovered = PayloadProcessor.extract(output, tmp_path / "recovered")

    assert recovered.stat().st_size == payload.stat().st_size
    assert recovered.read_bytes() == payload.read_bytes()


@pytest.mark.parametrize("control", ["\x1b", "\x00"])
def test_text_detection_keeps_sparse_forensic_control_characters(control: str, tmp_path: Path) -> None:
    candidate = tmp_path / "control-data.txt"
    candidate.write_text(f"plain text {control} with a marker", encoding="utf-8")
    assert FileDetector.looks_like_text(candidate)
    assert FileDetector().detect(candidate) == "txt"
    findings = DocumentPlugin().analyze(candidate)["document"]["text_analysis"]
    assert findings["nonstandard_control_character_count"] == 1


def test_text_detection_still_rejects_nul_heavy_binary(tmp_path: Path) -> None:
    candidate = tmp_path / "binary.bin"
    candidate.write_bytes((b"\x00\xff" * 2048))
    assert not FileDetector.looks_like_text(candidate)
    with pytest.raises(ValueError, match="unrecognized"):
        FileDetector().detect(candidate)


def test_docx_unicode_analysis_includes_headers_footers_and_comments(tmp_path: Path) -> None:
    doc = Document()
    doc.add_paragraph("Normal body text")
    doc.sections[0].header.paragraphs[0].text = "Header\u200b АＢ"
    doc.sections[0].footer.paragraphs[0].text = "Footer\u200c text"
    carrier = tmp_path / "parts.docx"
    doc.save(carrier)
    comments_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        '<w:comment w:id="1" w:author="tester"><w:p><w:r><w:t>Comment\u2060 АＢ</w:t></w:r></w:p></w:comment>'
        '</w:comments>'
    )
    with zipfile.ZipFile(carrier, "a", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("word/comments.xml", comments_xml)
        archive.writestr(
            "word/footnotes.xml",
            '<w:footnotes xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:footnote w:id="1"><w:p><w:r><w:t>Note\u200b text</w:t></w:r></w:p></w:footnote></w:footnotes>',
        )

    document = DocumentPlugin().analyze(carrier)["document"]
    by_part = document["text_analysis_by_part"]
    assert "word/header1.xml" in by_part
    assert "word/footer1.xml" in by_part
    assert "word/comments.xml" in by_part
    assert "word/footnotes.xml" in by_part
    assert by_part["word/header1.xml"]["zero_width_character_count"] == 1
    assert document["text_analysis"]["zero_width_character_count"] >= 4
    assert document["text_analysis"]["confusable_lookalike_count"] >= 4


def test_pdf_white_and_off_page_text_are_reported_as_indicators(tmp_path: Path) -> None:
    carrier = tmp_path / "pdf_hidden_text.pdf"
    writer = PdfWriter()
    page = writer.add_blank_page(width=200, height=200)
    stream = DecodedStreamObject()
    stream.set_data(b"1 1 1 rg BT /F1 12 Tf 1 0 0 1 500 500 Tm (hidden) Tj ET")
    page[NameObject("/Contents")] = writer._add_object(stream)
    with carrier.open("wb") as output:
        writer.write(output)

    document = DocumentPlugin().analyze(carrier)["document"]
    assert document["white_text_operator_count"] >= 1
    assert document["off_page_text_indicator_count"] >= 1
    summary = build_compact_summary({"format": "pdf", "file_name": carrier.name, "file_size_bytes": carrier.stat().st_size, "document": document})
    assert any("white-text" in message for _, message in summary["review_points"])
    assert any("off-page" in message for _, message in summary["review_points"])


def _make_stereo_wav(path: Path, frames: int = 100_000) -> None:
    import wave
    sample = np.zeros((frames, 2), dtype="<i2")
    sample[:, 0] = (np.arange(frames) % 1000).astype(np.int16)
    sample[:, 1] = ((np.arange(frames) * 3) % 1500).astype(np.int16)
    with wave.open(str(path), "wb") as writer:
        writer.setnchannels(2)
        writer.setsampwidth(2)
        writer.setframerate(16_000)
        writer.writeframes(sample.tobytes())


def test_stereo_wav_interleaved_lsb_finds_toolkit_payload_marker(tmp_path: Path) -> None:
    carrier = tmp_path / "stereo.wav"
    payload = tmp_path / "payload.txt"
    embedded = tmp_path / "stereo_embedded.wav"
    _make_stereo_wav(carrier)
    payload.write_text("stereo interleaved marker test", encoding="utf-8")
    AudioPayloadProcessor.embed(carrier, payload, embedded)

    findings = AudioPlugin().analyze(embedded)["signal_analysis"]["interleaved_stream_scan"]
    markers = [
        marker
        for order in findings.values()
        for marker in order.get("signature_matches", [])
    ]
    assert any(marker["signature"] == "IFSPAYLD" for marker in markers)


def test_image_interleaved_lsb_scan_finds_toolkit_payload_marker(tmp_path: Path) -> None:
    carrier = tmp_path / "carrier.png"
    payload = tmp_path / "payload.txt"
    embedded = tmp_path / "embedded.png"
    Image.new("RGB", (256, 256), (100, 120, 140)).save(carrier)
    payload.write_text("interleaved image marker", encoding="utf-8")
    ImagePayloadProcessor.embed(carrier, payload, embedded)

    findings = ImagePlugin().analyze(embedded)["lsb_stream_scan"]
    rgb_msb = findings["interleaved_orders"]["RGB"]["msb_first"]
    assert any(item["type"] == "IFSPAYLD" for item in rgb_msb["marker_matches"])


def test_lsb_view_export_creates_visual_and_both_packing_order_files(tmp_path: Path) -> None:
    carrier = tmp_path / "alpha.png"
    Image.new("RGBA", (32, 24), (10, 20, 30, 100)).save(carrier)
    outputs = ImagePlugin.export_lsb_views(carrier, tmp_path / "views", include_alpha=True, bit_order="both")
    assert len(outputs) == 15
    assert (tmp_path / "views" / "rgba_lsb_view.png").is_file()
    assert (tmp_path / "views" / "r_xor_g.png").is_file()
    assert (tmp_path / "views" / "rgba_lsb_msb_bytes.bin").is_file()
    assert (tmp_path / "views" / "rgba_lsb_lsb_bytes.bin").is_file()


def test_compact_terminal_summary_is_short_and_has_no_raw_histogram_dump() -> None:
    data = {
        "file_name": "sample.png",
        "format": "png",
        "file_size_bytes": 1200,
        "width": 1920,
        "height": 1080,
        "original_mode": "RGBA",
        "has_transparency": True,
        "channels": {"R": {"histogram_256_bins": list(range(256))}},
        "lsb_stream_scan": {"signature_matches": []},
    }
    report = render_report(data)
    assert "Dimensions" in report
    assert "histograms and full pixel metrics are available in the JSON report" in report
    assert "255" not in report
    assert len(report.splitlines()) < 30


def test_zip_archive_payload_round_trip(tmp_path: Path) -> None:
    carrier = tmp_path / "archive.zip"
    payload = tmp_path / "payload.txt"
    output = tmp_path / "embedded.zip"
    with zipfile.ZipFile(carrier, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("readme.txt", "archive member")
    payload.write_text("archive payload", encoding="utf-8")
    plugin = ZipArchivePlugin()
    plugin.embed(carrier, payload, output)
    recovered = plugin.extract(output, tmp_path / "recovered")
    assert recovered.read_bytes() == payload.read_bytes()


def test_zip_nested_archive_prefix_and_future_timestamp_are_reported(tmp_path: Path) -> None:
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as archive:
        archive.writestr("inner.txt", "inside")
    archive_path = tmp_path / "archive.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        future = zipfile.ZipInfo("future.txt", date_time=(2099, 1, 1, 0, 0, 0))
        archive.writestr(future, "future date")
        archive.writestr("nested.zip", inner.getvalue())
    data = archive_path.read_bytes()
    prefixed = tmp_path / "prefixed.zip"
    prefixed.write_bytes(b"unclaimed-prefix" + data)

    report = ZipArchivePlugin().analyze(prefixed)["archive"]
    assert report["prefix_data_bytes"] == len(b"unclaimed-prefix")
    assert report["future_timestamps"]
    assert any(item.get("status") == "inspected" for item in report["nested_archive_findings"])


def test_docx_added_payload_part_has_content_type_and_remains_readable(tmp_path: Path) -> None:
    carrier = tmp_path / "carrier.docx"
    payload = tmp_path / "payload.txt"
    embedded = tmp_path / "embedded.docx"
    document = Document()
    document.add_paragraph("Readable in Word-compatible applications")
    document.save(carrier)
    payload.write_text("docx content type test", encoding="utf-8")
    PayloadProcessor.embed(carrier, payload, embedded)
    with zipfile.ZipFile(embedded) as archive:
        types = archive.read("[Content_Types].xml")
        assert b'Extension="ifspayld"' in types
        assert "_infosec/InfosecToolkitPayload.ifspayld" in archive.namelist()
    assert Document(embedded).paragraphs[0].text.startswith("Readable in Word")
    recovered = PayloadProcessor.extract(embedded, tmp_path / "docx-recovered")
    assert recovered.read_bytes() == payload.read_bytes()


def test_video_analysis_plain_and_encrypted_round_trip(tmp_path: Path) -> None:
    imageio_ffmpeg = pytest.importorskip("imageio_ffmpeg")
    from infosec_toolkit.plugins.video.plugin import VideoPlugin

    ffmpeg = imageio_ffmpeg.get_ffmpeg_exe()
    carrier = tmp_path / "source.mkv"
    command = [
        ffmpeg, "-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i",
        "testsrc=size=128x128:rate=10:duration=8", "-c:v", "ffv1", "-pix_fmt", "bgr0", "-y", str(carrier),
    ]
    subprocess.run(command, check=True, capture_output=True)
    payload = tmp_path / "video_payload.txt"
    payload.write_text("lossless frame-LSB payload", encoding="utf-8")
    plugin = VideoPlugin()

    analysis = plugin.analyze(carrier)
    assert analysis["video"]["frame_count"] == 80
    assert analysis["video"]["container_analysis"]["container"] == "Matroska/WebM EBML"
    sampled_frames = plugin.export_sampled_frames(carrier, tmp_path / "frame-previews", count=3)
    assert len(sampled_frames) == 3
    assert all(path.is_file() and Image.open(path).format == "PNG" for path in sampled_frames)

    plain_output = tmp_path / "plain_embedded.mkv"
    plugin.embed(carrier, payload, plain_output)
    plain_recovered = plugin.extract(plain_output, tmp_path / "plain-recovered")
    assert plain_recovered.read_bytes() == payload.read_bytes()

    encrypted_output = tmp_path / "encrypted_embedded.mkv"
    plugin.embed(carrier, payload, encrypted_output, password="VideoSecurePass2026")
    encrypted_recovered = plugin.extract(encrypted_output, tmp_path / "encrypted-recovered", password="VideoSecurePass2026")
    assert encrypted_recovered.read_bytes() == payload.read_bytes()


def test_video_detection_is_content_based_for_renamed_webm(tmp_path: Path) -> None:
    imageio_ffmpeg = pytest.importorskip("imageio_ffmpeg")
    from infosec_toolkit.plugins.video.plugin import VideoPlugin
    ffmpeg = imageio_ffmpeg.get_ffmpeg_exe()
    mkv = tmp_path / "source.webm"
    subprocess.run([
        ffmpeg, "-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=size=64x64:rate=5:duration=1",
        "-c:v", "libvpx", "-deadline", "realtime", "-y", str(mkv),
    ], check=True, capture_output=True)
    renamed = tmp_path / "renamed.data"
    renamed.write_bytes(mkv.read_bytes())
    assert VideoPlugin().detect_format(renamed) == "webm"
    assert FileDetector().detect(renamed) == "webm"
