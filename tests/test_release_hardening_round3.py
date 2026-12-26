from __future__ import annotations

import struct
import wave
import zipfile
from pathlib import Path

import numpy as np
import pytest
from PIL import Image
from docx import Document

from infosec_toolkit.cli import main
from infosec_toolkit.core.payload_processor import PayloadProcessor
from infosec_toolkit.core.reporting import build_compact_summary
from infosec_toolkit.plugins.archive.plugin import ZipArchivePlugin
from infosec_toolkit.plugins.audio.plugin import AudioPlugin


def _make_wav(path: Path, frames: int = 10_000, channels: int = 2) -> Path:
    timeline = np.arange(frames, dtype=np.int64)
    tone = (np.sin(timeline * 2 * np.pi * 440 / 8000) * 12_000).astype("<i2")
    interleaved = np.column_stack([tone] * channels).astype("<i2").tobytes()
    with wave.open(str(path), "wb") as output:
        output.setnchannels(channels)
        output.setsampwidth(2)
        output.setframerate(8000)
        output.writeframes(interleaved)
    return path


def _set_zip_member_encrypted_flag(path: Path, target_name: str) -> None:
    data = bytearray(path.read_bytes())
    offset = 0
    while True:
        offset = data.find(b"PK\x03\x04", offset)
        if offset < 0:
            break
        name_len, extra_len = struct.unpack_from("<HH", data, offset + 26)
        name = bytes(data[offset + 30:offset + 30 + name_len]).decode("utf-8")
        if name == target_name:
            flags = struct.unpack_from("<H", data, offset + 6)[0]
            struct.pack_into("<H", data, offset + 6, flags | 1)
        offset += 30 + name_len + extra_len

    offset = 0
    while True:
        offset = data.find(b"PK\x01\x02", offset)
        if offset < 0:
            break
        name_len, extra_len, comment_len = struct.unpack_from("<HHH", data, offset + 28)
        name = bytes(data[offset + 46:offset + 46 + name_len]).decode("utf-8")
        if name == target_name:
            flags = struct.unpack_from("<H", data, offset + 8)[0]
            struct.pack_into("<H", data, offset + 8, flags | 1)
        offset += 46 + name_len + extra_len + comment_len
    path.write_bytes(data)


def test_wav_analysis_uses_configured_bounded_window(monkeypatch, tmp_path: Path) -> None:
    carrier = _make_wav(tmp_path / "long.wav", frames=10_000, channels=2)
    monkeypatch.setattr(AudioPlugin, "MAX_ANALYSIS_FRAMES", 256)
    report = AudioPlugin().analyze(carrier)
    assert report["audio"]["frame_count"] == 10_000
    assert report["signal_analysis"]["sample_count_per_channel"] == 10_000
    assert report["signal_analysis"]["analysis_truncated"] is False
    assert report["signal_analysis"]["analysis_frame_limit"] == 256
    assert report["signal_analysis"]["analysis_window_count"] == 40


def test_encrypted_zip_member_is_reported_and_other_members_are_checked(tmp_path: Path) -> None:
    carrier = tmp_path / "encrypted-member.zip"
    with zipfile.ZipFile(carrier, "w") as archive:
        archive.writestr("secret.enc", b"not decrypted by the analysis pass")
        archive.writestr("ordinary.txt", b"ordinary member")
    _set_zip_member_encrypted_flag(carrier, "secret.enc")

    result = ZipArchivePlugin().analyze(carrier)["archive"]
    assert result["crc_integrity_check"] == "partial"
    assert result["crc_skipped_encrypted_members"] == ["secret.enc"]
    assert result["crc_checked_member_count"] == 1


def test_require_encrypted_refuses_plain_payload(tmp_path: Path) -> None:
    carrier = Image.new("RGB", (128, 128), (12, 34, 56))
    carrier_path = tmp_path / "carrier.png"
    payload_path = tmp_path / "message.txt"
    embedded_path = tmp_path / "plain.png"
    carrier.save(carrier_path)
    payload_path.write_text("plaintext by design", encoding="utf-8")
    PayloadProcessor.embed(carrier_path, payload_path, embedded_path)

    with pytest.raises(ValueError, match="encrypted"):
        PayloadProcessor.extract(embedded_path, tmp_path / "output", require_encrypted=True)


def test_malformed_docx_cli_error_is_one_line_without_traceback(tmp_path: Path, capsys) -> None:
    good = tmp_path / "good.docx"
    document = Document()
    document.add_paragraph("A small valid document")
    document.save(good)
    malformed = tmp_path / "malformed.docx"
    with zipfile.ZipFile(good, "r") as source, zipfile.ZipFile(malformed, "w") as target:
        for item in source.infolist():
            raw = b"<w:document" if item.filename == "word/document.xml" else source.read(item)
            target.writestr(item, raw)

    result = main(["analyze", str(malformed), "--no-exiftool"])
    captured = capsys.readouterr()
    assert result == 2
    assert "Error:" in captured.err
    assert "Traceback" not in captured.err


def test_menu_lists_analysis_and_payload_formats_separately(monkeypatch, capsys) -> None:
    import builtins
    choices = iter(["4", "", "6"])
    monkeypatch.setattr(builtins, "input", lambda prompt="": next(choices))
    result = main([])
    output = capsys.readouterr().out
    assert result == 0
    assert "ANALYSIS FORMATS" in output
    assert "PAYLOAD CARRIERS" in output
    assert "JPEG" in output
    assert "WEBM" in output


def test_compact_image_summary_displays_real_estimated_capacity() -> None:
    summary = build_compact_summary({
        "format": "png",
        "file_name": "photo.png",
        "file_size_bytes": 1024,
        "width": 100,
        "height": 100,
        "original_mode": "RGBA",
        "has_transparency": True,
        "payload_capacity": {
            "available_bytes": 3700,
            "maximum_payload_bytes_for_example_filename": 3600,
        },
        "color_analysis": {"unique_rgb_color_count": 4},
    })
    rows = dict(summary["summary"])
    assert rows["Payload capacity"] == "3.5 KB"
    assert rows["Unique colours"] == "4"


def test_video_with_audio_round_trip_and_lossy_reencode_check(tmp_path: Path) -> None:
    imageio_ffmpeg = pytest.importorskip("imageio_ffmpeg")
    from infosec_toolkit.plugins.video.plugin import VideoPlugin

    ffmpeg = imageio_ffmpeg.get_ffmpeg_exe()
    source = tmp_path / "source-with-audio.mkv"
    subprocess_command = [
        ffmpeg, "-hide_banner", "-loglevel", "error",
        "-f", "lavfi", "-i", "testsrc=size=96x96:rate=8:duration=3",
        "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=16000:duration=3",
        "-c:v", "ffv1", "-pix_fmt", "bgr0", "-c:a", "flac", "-shortest", "-y", str(source),
    ]
    import subprocess
    subprocess.run(subprocess_command, check=True, capture_output=True)

    payload = tmp_path / "audio-video-payload.txt"
    payload.write_text("video with audio stream", encoding="utf-8")
    embedded = tmp_path / "embedded-with-audio.mkv"
    plugin = VideoPlugin()
    plugin.embed(source, payload, embedded)
    analysis = plugin.analyze(embedded)
    assert analysis["video"]["audio_stream_present"] is True

    reencoded = tmp_path / "lossy-reencoded.mkv"
    subprocess.run([
        ffmpeg, "-hide_banner", "-loglevel", "error", "-i", str(embedded),
        "-c:v", "libx264", "-preset", "ultrafast", "-crf", "23", "-c:a", "copy", "-y", str(reencoded),
    ], check=True, capture_output=True)
    comparison = plugin.verify_reencode(embedded, reencoded, tmp_path / "verify")
    assert comparison["survived_lossy_reencode"] is False
    assert comparison.get("original_payload_sha256")


def test_image_scan_checks_upper_bit_planes_and_column_order(tmp_path: Path) -> None:
    from infosec_toolkit.plugins.image.plugin import ImagePlugin

    marker = b"IFSPAYLD"
    bits = np.unpackbits(np.frombuffer(marker, dtype=np.uint8), bitorder="big")
    values = np.zeros((16 * 16 * 3,), dtype=np.uint8)
    values[:bits.size] = (bits.astype(np.uint8) << 4)
    image = Image.fromarray(values.reshape(16, 16, 3), mode="RGB")
    carrier = tmp_path / "upper-bit-marker.png"
    image.save(carrier)

    report = ImagePlugin().analyze(carrier)
    higher = report["lsb_stream_scan"]["higher_bit_plane_scans"]["bit_4"]
    assert any(
        item.get("type") == "IFSPAYLD"
        for item in higher["RGB"]["msb_first"]["signature_matches"]
    )
    assert "RGB_COLUMN_MAJOR" in report["lsb_stream_scan"]["interleaved_orders"]


def test_plugin_discovery_warnings_are_visible_in_cli(monkeypatch, tmp_path: Path, capsys) -> None:
    from infosec_toolkit.core.plugin_manager import PluginManager

    carrier = Image.new("RGB", (32, 32), (20, 30, 40))
    carrier_path = tmp_path / "warning.png"
    carrier.save(carrier_path)
    original = PluginManager.discover_plugins

    def discover_with_warning(self):
        registry = original(self)
        self.discovery_warnings.append("Test plugin could not load: missing optional module.")
        return registry

    monkeypatch.setattr(PluginManager, "discover_plugins", discover_with_warning)
    result = main(["analyze", str(carrier_path), "--no-exiftool"])
    captured = capsys.readouterr()
    assert result == 0
    assert "Plugin warning: Test plugin could not load" in captured.err


def test_zip_local_header_crc_mismatch_is_reported(tmp_path: Path) -> None:
    carrier = tmp_path / "local-header-mismatch.zip"
    with zipfile.ZipFile(carrier, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("record.txt", b"record data")
    data = bytearray(carrier.read_bytes())
    local = data.find(b"PK\x03\x04")
    stored_crc = struct.unpack_from("<I", data, local + 14)[0]
    struct.pack_into("<I", data, local + 14, stored_crc ^ 0x01010101)
    carrier.write_bytes(data)

    archive_report = ZipArchivePlugin().analyze(carrier)["archive"]
    issues = archive_report["local_header_consistency"]["mismatches"]
    assert any(issue["issue"] == "local_central_crc_mismatch" for issue in issues)


def test_zip_password_protected_payload_round_trip(tmp_path: Path) -> None:
    carrier = tmp_path / "protected-archive.zip"
    payload = tmp_path / "archive-secret.txt"
    output = tmp_path / "protected-embedded.zip"
    with zipfile.ZipFile(carrier, "w") as archive:
        archive.writestr("readme.txt", "archive carrier")
    payload.write_text("encrypted archive payload", encoding="utf-8")
    plugin = ZipArchivePlugin()
    plugin.embed(carrier, payload, output, password="ArchiveSecurePass2026")
    recovered = plugin.extract(output, tmp_path / "recovered", password="ArchiveSecurePass2026", require_encrypted=True)
    assert recovered.read_bytes() == payload.read_bytes()
