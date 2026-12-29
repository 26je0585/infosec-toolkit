from __future__ import annotations

from pathlib import Path

from infosec_toolkit.plugins.audio.plugin import AudioPlugin
from infosec_toolkit.core.audio_payload import AudioPayloadProcessor
from infosec_toolkit.core.payload_codec import PayloadCodec
from infosec_toolkit.core.payload_crypto import PayloadCrypto


def test_shipped_wav_sample_has_encrypted_demo_capacity_and_info_metadata():
    project_root = Path(__file__).resolve().parents[1]
    carrier = project_root / "samples" / "embedding" / "carriers" / "sample.wav"
    payload = project_root / "samples" / "embedding" / "payloads" / "secret_message.txt"
    package_size = PayloadCodec.required_size(payload.name, payload.stat().st_size)
    # Account for AES-GCM tag, envelope header/salt/nonce and outer package filename/header.
    encrypted_envelope_size = package_size + PayloadCrypto.BOOTSTRAP_SIZE + PayloadCrypto.TAG_SIZE
    wrapped_size = PayloadCodec.required_size(PayloadCrypto.WRAPPED_FILENAME, encrypted_envelope_size)
    info = AudioPayloadProcessor._parse_wave(carrier.read_bytes())
    assert info["sample_count"] // 8 >= wrapped_size
    report = AudioPlugin().analyze(carrier)["audio"]["riff_container"]
    assert report["list_info_metadata"]["INAM"] == "Infosec Toolkit sample.wav"
    assert "XTRA" in report["unknown_chunk_ids"]


def test_shipped_zip_sample_supports_archive_analysis():
    from infosec_toolkit.plugins.archive.plugin import ZipArchivePlugin

    project_root = Path(__file__).resolve().parents[1]
    carrier = project_root / "samples" / "embedding" / "carriers" / "sample.zip"
    report = ZipArchivePlugin().analyze(carrier)
    assert report["archive"]["member_count"] >= 2
    assert report["archive"]["nested_archive_findings"]


def test_shipped_video_sample_supports_analysis():
    import pytest
    pytest.importorskip("imageio_ffmpeg")
    from infosec_toolkit.plugins.video.plugin import VideoPlugin

    project_root = Path(__file__).resolve().parents[1]
    carrier = project_root / "samples" / "embedding" / "carriers" / "sample.mkv"
    report = VideoPlugin().analyze(carrier)
    assert report["video"]["frame_count"] > 0
    assert report["video"]["audio_stream_present"] is True
