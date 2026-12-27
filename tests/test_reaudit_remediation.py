"""Regression tests for the 27 December 2026 re-audit findings."""
from __future__ import annotations

import io
import os
import time
import wave
import zipfile
from pathlib import Path

import numpy as np
import pytest
from PIL import Image
from pypdf import PdfWriter

from infosec_toolkit.core.file_detector import FileDetector
from infosec_toolkit.core.header_analyzer import HeaderAnalyzer
from infosec_toolkit.core.image_payload import ImagePayloadProcessor
from infosec_toolkit.core.media_containers import gif_structure, matroska_structure
from infosec_toolkit.core.reporting import build_compact_summary
from infosec_toolkit.core.signature_scanner import EmbeddedSignatureScanner, find_stream_signature
from infosec_toolkit.plugins.archive.plugin import ZipArchivePlugin
from infosec_toolkit.plugins.audio.plugin import AudioPlugin
from infosec_toolkit.plugins.image.plugin import ImagePlugin
from infosec_toolkit.plugins.video.plugin import VideoFrameProcessor, VideoPlugin, VideoTools


def noise_image(size=(96, 80), seed=1) -> Image.Image:
    data = np.random.default_rng(seed).integers(0, 256, (size[1], size[0], 3), dtype=np.uint8)
    return Image.fromarray(data)


def zip_bytes(name="notes.txt", data=b"hello") -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(name, data)
    return buffer.getvalue()


def appended(path: Path, fmt: str) -> dict:
    return HeaderAnalyzer().analyze(path, fmt)["appended_data"]


def review_text(report: dict) -> str:
    return " ".join(message for _, message in build_compact_summary(report)["review_points"])


@pytest.mark.parametrize("quality", [50, 75, 90, 100])
@pytest.mark.parametrize("options", [{}, {"progressive": True}, {"restart_marker_blocks": 4}])
def test_ordinary_jpeg_has_no_structure_warning(tmp_path, quality, options):
    for seed in range(4):
        path = tmp_path / f"{seed}.jpg"
        noise_image((320, 240), seed).save(path, quality=quality, **options)
        structure = ImagePlugin().analyze(path)["structure_analysis"]
        assert structure["warnings"] == []
        assert structure["eoi_found"] and structure["trailing_bytes_after_eoi"] == 0


def test_malformed_jpeg_is_still_reported(tmp_path):
    path = tmp_path / "bad.jpg"
    path.write_bytes(b"\xff\xd8\xff\xe0\xff\xff" + b"x" * 20)
    assert ImagePlugin._jpeg_structure(path)["warnings"]
    noise_image().save(path)
    path.write_bytes(path.read_bytes()[:-200])
    assert any("missing" in w for w in ImagePlugin._jpeg_structure(path)["warnings"])


@pytest.mark.parametrize("fmt", ["gif", "tiff", "webp"])
def test_container_tail_is_reported_and_clean_file_is_quiet(tmp_path, fmt):
    path = tmp_path / f"image.{fmt}"
    noise_image().save(path, save_all=True, append_images=[noise_image(seed=2)])
    clean_size = path.stat().st_size
    clean = appended(path, fmt)
    assert clean["checked"] is True and clean["detected"] is False
    assert ImagePlugin().analyze(path)["structure_analysis"]["appended_data_detected"] is False
    marker = b"hidden trailing text"
    with path.open("ab") as stream:
        stream.write(marker)
    tail = appended(path, fmt)
    assert tail["detected"] is True
    assert tail["offset_bytes"] + tail["appended_bytes"] == clean_size + len(marker)
    structure = ImagePlugin().analyze(path)["structure_analysis"]
    assert structure["appended_data_detected"] is True
    # The count runs from the container's logical end. Pillow leaves a few zero
    # padding bytes after a multi-page TIFF, so they are included once a real
    # tail exists (and ignored when there is none).
    padding = path.read_bytes()[tail["offset_bytes"]:clean_size]
    assert padding.strip(b"\x00") == b""
    assert structure["trailing_bytes"] == tail["appended_bytes"] == len(padding) + len(marker)
    if fmt != "tiff":
        assert padding == b""


@pytest.mark.parametrize("compression", [None, "tiff_lzw", "tiff_adobe_deflate", "jpeg"])
def test_clean_tiff_variants_have_no_tail(tmp_path, compression):
    path = tmp_path / "image.tiff"
    noise_image((200, 300)).save(path, compression=compression, exif=Image.Exif())
    assert appended(path, "tiff")["detected"] is False


def test_truncated_gif_is_flagged(tmp_path):
    path = tmp_path / "image.gif"
    noise_image().save(path)
    path.write_bytes(path.read_bytes()[:-50])
    assert appended(path, "gif")["checked"] is False
    assert "truncated" in appended(path, "gif")["note"]


def element(identifier: str, payload: bytes) -> bytes:
    return bytes.fromhex(identifier) + bytes([0x80 | len(payload)]) + payload


def test_matroska_segment_end_and_tail(tmp_path):
    path = tmp_path / "clip.mkv"
    path.write_bytes(element("1A45DFA3", b"abc") + element("18538067", element("EC", b"1234")))
    assert matroska_structure(path)["warnings"] == []
    assert appended(path, "mkv")["detected"] is False
    with path.open("ab") as stream:
        stream.write(b"tail text")
    assert appended(path, "mkv")["appended_bytes"] == 9


def test_ffmpeg_matroska_end_is_established_and_tail_detected(tmp_path):
    path = tmp_path / "real.mkv"
    make_video(path, frames=30, audio_seconds=3)
    size = path.stat().st_size
    walked = matroska_structure(path)
    assert walked == {"logical_end": size, "warnings": []}
    # FFmpeg writes an explicit (not "unknown") Segment size on seekable output.
    data = path.read_bytes()
    start = data.index(bytes.fromhex("18538067")) + 4
    width = 9 - data[start].bit_length()
    declared = int.from_bytes(data[start:start + width], "big") & ((1 << (7 * width)) - 1)
    assert start + width + declared == size
    clean = appended(path, "mkv")
    assert clean["checked"] is True and clean["detected"] is False
    with path.open("ab") as stream:
        stream.write(b"genuine tail")
    tail = appended(path, "mkv")
    assert tail["detected"] is True
    assert (tail["offset_bytes"], tail["appended_bytes"]) == (size, 12)


def test_attachment_range_scan_is_memory_mapped_and_bounded(tmp_path, monkeypatch):
    path = tmp_path / "doc.pdf"
    body = b"<< /Type /EmbeddedFile >>\nstream\nPK\nendstream\nendobj\n"
    path.write_bytes(b"%PDF-1.7\n" + body + b"<< /Type /EmbeddedFile >>\nstream\n" * 2000)
    monkeypatch.setattr(Path, "read_bytes", lambda self: pytest.fail("whole-file read"))
    ranges = EmbeddedSignatureScanner._attachment_ranges(path)
    assert len(ranges) == 1 and ranges[0][0] < path.stat().st_size
    monkeypatch.setattr(EmbeddedSignatureScanner, "MAX_SCAN_BYTES", 10)
    assert EmbeddedSignatureScanner._attachment_ranges(path) == []


@pytest.mark.parametrize("name", ["notes.zip", "minutes.docx"])
def test_pdf_attachment_is_not_appended_data(tmp_path, name):
    path = tmp_path / "doc.pdf"
    writer = PdfWriter()
    writer.add_blank_page(200, 200)
    writer.add_attachment(name, zip_bytes())
    with path.open("wb") as stream:
        writer.write(stream)
    assert appended(path, "pdf")["detected"] is False
    with path.open("ab") as stream:
        stream.write(zip_bytes())
    assert appended(path, "pdf")["detected"] is True


@pytest.mark.parametrize("junk", [10, 70_000, 200_000])
def test_text_with_zip_and_junk_is_accepted(tmp_path, junk):
    path = tmp_path / "note.txt"
    path.write_bytes(b"ordinary words\n" * 4 + zip_bytes() + b"j" * junk)
    assert FileDetector().detect(path) == "txt"
    if junk <= 70_000:
        assert appended(path, "txt")["detected"] is True


def test_zip_report_does_not_mention_plain_text(tmp_path):
    path = tmp_path / "a.zip"
    path.write_bytes(zip_bytes())
    report = ZipArchivePlugin().analyze(path)
    report["header_analysis"] = HeaderAnalyzer().analyze(path, "zip")
    assert report["header_analysis"]["appended_data"]["detected"] is False
    assert "plain text" not in str(report["header_analysis"])
    assert not [m for level, m in build_compact_summary(report)["review_points"] if level == "REVIEW"]


@pytest.mark.parametrize("suffix", ["png", "bmp"])
def test_encrypted_image_payload_locator_is_reported(tmp_path, suffix):
    carrier, payload = tmp_path / f"c.{suffix}", tmp_path / "secret.txt"
    noise_image((120, 120)).save(carrier)
    payload.write_bytes(b"secret")
    plugin = ImagePlugin()
    assert plugin.analyze(carrier)["protected_payload_locator"] is None
    for password in ("correct horse battery", None):
        output = tmp_path / f"{bool(password)}.{suffix}"
        plugin.embed(carrier, payload, output, password=password)
        report = plugin.analyze(output)
        assert bool(report["protected_payload_locator"]) is bool(password)
        assert "payload" in review_text(report)
        recovered = plugin.extract(output, tmp_path / f"out-{bool(password)}", password=password)
        assert recovered.read_bytes() == b"secret"


def test_forged_locator_fails_quickly(tmp_path):
    rgb = np.zeros((4000, 4000, 3), dtype=np.uint8)
    preamble = ImagePayloadProcessor.IMAGE_V4_BOOTSTRAP.pack(
        ImagePayloadProcessor.IMAGE_V4_BOOTSTRAP_MAGIC, 4_000_000, b"s" * 16, b"n" * 12
    )
    bits = np.unpackbits(np.frombuffer(preamble, dtype=np.uint8))
    rgb.reshape(-1)[: bits.size] = bits
    path = tmp_path / "forged.png"
    Image.fromarray(rgb).save(path)
    started = time.monotonic()
    with pytest.raises(ValueError, match="incorrect or image data"):
        ImagePayloadProcessor.extract(path, tmp_path / "out", placement_password="correct horse battery")
    assert time.monotonic() - started < 15


def nested_zip(levels: int, member: bytes) -> bytes:
    data = zip_bytes("image.png", member)
    for index in range(levels):
        data = zip_bytes(f"level{index}.zip", data)
    return data


def test_nested_depth_and_image_count_are_disclosed(tmp_path):
    buffer = io.BytesIO()
    noise_image((16, 16)).save(buffer, format="PNG")
    png = buffer.getvalue()
    path = tmp_path / "deep.zip"
    path.write_bytes(nested_zip(5, png))
    archive = ZipArchivePlugin().analyze(path)["archive"]
    assert archive["nested_image_analysis_count"] == 1
    path.write_bytes(nested_zip(6, png))
    report = ZipArchivePlugin().analyze(path)
    assert "skipped 1 item(s)" in review_text(report)
    with zipfile.ZipFile(path, "w") as output:
        for index in range(35):
            output.writestr(f"{index}.png", png)
    report = ZipArchivePlugin().analyze(path)
    assert report["archive"]["nested_image_skipped_count"] == 3
    assert "3 image(s) were not analysed" in review_text(report)


@pytest.mark.parametrize("fmt", ["gif", "tiff", "webp"])
def test_later_frames_are_analysed_and_limit_disclosed(tmp_path, monkeypatch, fmt):
    path = tmp_path / f"multi.{fmt}"
    noise_image().save(path, save_all=True, append_images=[noise_image(seed=2), noise_image(seed=3)])
    assert ImagePlugin().analyze(path)["frame_analysis"]["frames_analysed"] == 3
    monkeypatch.setenv("INFOSEC_MAX_IMAGE_FRAMES", "2")
    report = ImagePlugin().analyze(path)
    assert report["frame_analysis"]["frames_skipped"] == 1
    assert "1 of 3 image frames were skipped" in review_text(report)


def test_random_noise_raises_no_jpeg_or_gzip_lsb_signature():
    packed = b"\x00\xff\xd8\xff\x13\x37\x00\x00" + b"\x1f\x8b\x08\xff" + b"\x00" * 16
    assert find_stream_signature(packed, b"\xff\xd8\xff", "JPEG") == -1
    assert find_stream_signature(packed, b"\x1f\x8b\x08", "GZIP") == -1
    real = io.BytesIO()
    noise_image().save(real, format="JPEG")
    assert find_stream_signature(real.getvalue(), b"\xff\xd8\xff", "JPEG") == 0


def write_wav(path: Path, samples: np.ndarray, rate=16_000):
    with wave.open(str(path), "wb") as output:
        output.setnchannels(1)
        output.setsampwidth(2)
        output.setframerate(rate)
        output.writeframes(np.clip(samples, -32768, 32767).astype("<i2").tobytes())


def audio_text(tmp_path, samples) -> str:
    path = tmp_path / "a.wav"
    write_wav(path, samples)
    return review_text(AudioPlugin().analyze(path))


def test_clean_audio_reports_no_echo_or_noise_segment(tmp_path):
    noise = np.random.default_rng(5).normal(0, 3000, 48_000)
    tone = 8000 * np.sin(2 * np.pi * 440 * np.arange(48_000) / 16_000)
    for samples in (noise, tone):
        text = audio_text(tmp_path, samples)
        assert "Possible echo" not in text and "Noise-like" not in text
        assert "candidates" not in text


@pytest.mark.parametrize("delay_ms", [1, 5, 100])
def test_echo_lag_is_reported(tmp_path, delay_ms):
    samples = np.random.default_rng(6).normal(0, 3000, 48_000)
    delay = delay_ms * 16
    samples[delay:] += 0.5 * samples[:-delay].copy()
    assert f"lag {delay_ms} ms" in audio_text(tmp_path, samples)


def test_noise_burst_time_range_is_reported(tmp_path):
    samples = 3000 * np.sin(2 * np.pi * 440 * np.arange(64_000) / 16_000)
    samples[32_000:48_000] = np.random.default_rng(7).normal(0, 8000, 16_000)
    text = audio_text(tmp_path, samples)
    assert "Noise-like" in text and "2.00-3.00 s" in text


def test_invisible_pdf_text_is_in_default_report():
    report = {"format": "pdf", "document": {"invisible_text_rendering_mode_count": 2}}
    points = build_compact_summary(report)["review_points"]
    assert any(level == "REVIEW" and "render mode 3" in message for level, message in points)


def make_video(path: Path, frames=20, audio_seconds=0):
    import subprocess
    command = [VideoTools._ffmpeg(), "-v", "error", "-f", "lavfi", "-i", f"testsrc=size=64x48:rate=10:duration={frames / 10}"]
    if audio_seconds:
        command += ["-f", "lavfi", "-i", f"sine=frequency=440:duration={audio_seconds}", "-c:a", "flac"]
    subprocess.run(command + ["-c:v", "ffv1", str(path)], check=True)


def test_video_covers_all_frames_and_full_audio_and_discloses_limits(tmp_path, monkeypatch):
    path = tmp_path / "clip.mkv"
    make_video(path, frames=400, audio_seconds=40)
    report = VideoPlugin().analyze(path)
    video = report["video"]
    assert video["frames_analysed"] == 400 and video["frames_skipped"] == 0
    assert video["audio_stream"]["duration_analysed_seconds"] == pytest.approx(40, abs=0.2)
    assert video["audio_stream"]["analysis_truncated"] is False
    assert appended(path, "mkv")["detected"] is False
    monkeypatch.setenv("INFOSEC_MAX_VIDEO_FRAMES", "5")
    monkeypatch.setenv("INFOSEC_MAX_VIDEO_AUDIO_SECONDS", "10")
    text = review_text(VideoPlugin().analyze(path))
    assert "395 were skipped" in text and "first 10.0 s of audio" in text


def test_video_output_rejects_dangling_symlink(tmp_path):
    carrier, payload = tmp_path / "clip.mkv", tmp_path / "p.txt"
    make_video(carrier)
    payload.write_bytes(b"data")
    target, link = tmp_path / "target.mkv", tmp_path / "out.mkv"
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(FileExistsError):
        VideoFrameProcessor.embed(carrier, payload, link)
    assert not target.exists()


def test_pdf_attachment_signatures_are_informational(tmp_path):
    path = tmp_path / "doc.pdf"
    writer = PdfWriter()
    writer.add_blank_page(200, 200)
    writer.add_attachment("notes.zip", zip_bytes())
    with path.open("wb") as stream:
        writer.write(stream)
    report = {"format": "pdf", "header_analysis": HeaderAnalyzer().analyze(path, "pdf")}
    points = build_compact_summary(report)["review_points"]
    assert not [message for level, message in points if level == "REVIEW"]
    assert any("inside PDF attachment" in message for _, message in points)


def test_video_frame_over_pixel_budget_is_not_analysed(tmp_path, monkeypatch):
    path = tmp_path / "clip.mkv"
    make_video(path)
    monkeypatch.setenv("INFOSEC_MAX_VIDEO_PIXELS", str(64 * 48 - 1))
    report = VideoPlugin().analyze(path)
    assert report["video"]["frames_analysed"] == 0
    assert report["video"]["lsb_scan"]["lsb_one_percentage"] is None
    assert "No video frame could be analysed" in review_text(report)


def test_gif_plain_text_extension_is_walked_without_false_tail(tmp_path):
    path = tmp_path / "text.gif"
    Image.new("P", (8, 8)).save(path)
    data = path.read_bytes()
    assert data.endswith(b"\x3b")
    header = b"\x21\x01\x0c" + bytes([0, 0, 0, 0, 8, 0, 8, 0, 8, 8, 1, 0])
    path.write_bytes(data[:-1] + header + b"\x02Hi\x00" + b"\x3b")
    with Image.open(path) as image:
        image.load()
    assert gif_structure(path) == {"logical_end": path.stat().st_size, "warnings": []}
    assert appended(path, "gif")["detected"] is False
    path.write_bytes(path.read_bytes() + b"tail")
    assert appended(path, "gif")["appended_bytes"] == 4


def test_encrypted_video_satisfies_require_encrypted(tmp_path):
    carrier, payload = tmp_path / "clip.mkv", tmp_path / "p.txt"
    make_video(carrier)
    payload.write_bytes(b"video secret")
    plugin = VideoPlugin()
    output = plugin.embed(carrier, payload, tmp_path / "out.mkv", password="VideoSecurePass2026")
    recovered = plugin.extract(output, tmp_path / "got", password="VideoSecurePass2026", require_encrypted=True)
    assert recovered.name == "p.txt" and recovered.read_bytes() == b"video secret"
