import numpy as np

import wave

import pytest

from infosec_toolkit.core.plugin_manager import PluginManager
from infosec_toolkit.plugins.audio.plugin import AudioPlugin


def create_wav(
    file_path,
    channels=2,
    sample_width=2,
    sample_rate=8000,
    frame_count=800,
):
    audio_data = (
        b"\x00" * frame_count * channels * sample_width
    )

    with wave.open(str(file_path), "wb") as audio_file:
        audio_file.setnchannels(channels)
        audio_file.setsampwidth(sample_width)
        audio_file.setframerate(sample_rate)
        audio_file.writeframes(audio_data)


def test_supported_formats():
    plugin = AudioPlugin()

    assert plugin.name == "Audio Plugin"
    assert plugin.supported_formats == ("wav",)


def test_analyze_pcm_wav(tmp_path):
    audio_path = tmp_path / "sample.wav"

    create_wav(audio_path)

    result = AudioPlugin().analyze(audio_path)
    audio = result["audio"]

    assert result["format"] == "wav"
    assert result["file_name"] == "sample.wav"

    assert audio["channel_count"] == 2
    assert audio["sample_width_bytes"] == 2
    assert audio["sample_width_bits"] == 16
    assert audio["sample_rate_hz"] == 8000
    assert audio["frame_count"] == 800
    assert audio["duration_seconds"] == 0.1
    assert audio["compression_type"] == "NONE"
    assert audio["estimated_bit_rate_bps"] == 256000
    assert audio["audio_data_bytes"] == 3200


def test_plugin_manager_discovers_wav():
    manager = PluginManager()
    manager.discover_plugins()

    plugin = manager.get_plugin("wav")

    assert plugin.name == "Audio Plugin"
    assert "wav" in manager.get_supported_formats()


def test_reject_invalid_wav(tmp_path):
    audio_path = tmp_path / "invalid.wav"
    audio_path.write_text("This is not a WAV file")

    with pytest.raises(ValueError):
        AudioPlugin().analyze(audio_path)


def test_reject_missing_wav(tmp_path):
    audio_path = tmp_path / "missing.wav"

    with pytest.raises(FileNotFoundError):
        AudioPlugin().analyze(audio_path)


def test_autocorrelation_scans_short_and_long_echo_lags_in_long_recording():
    rng = np.random.default_rng(44)
    sample_rate = 8000
    source = rng.normal(0, 1000, sample_rate * 30)
    delayed = np.zeros_like(source)
    delay = int(sample_rate * 0.1)
    delayed[delay:] = source[:-delay]
    recording = (source + 0.45 * delayed).astype(np.int16)
    result = AudioPlugin._autocorrelation_indicators(recording, sample_rate)
    candidate_lags = [round(item["lag_ms"]) for item in result["candidate_peaks"]]
    assert result["window_count"] > 1
    assert any(abs(value - 100) <= 2 for value in candidate_lags)


def test_riff_metadata_reader_decodes_list_info_and_unknown_chunks(tmp_path):
    import struct
    path = tmp_path / "metadata.wav"
    fmt = struct.pack("<HHIIHH", 1, 1, 8000, 16000, 2, 16)
    audio_data = b"\x00\x00" * 256
    info_value = b"Unit Test Artist\x00"
    info_item = b"IART" + len(info_value).to_bytes(4, "little") + info_value
    list_payload = b"INFO" + info_item + (b"\x00" if len(info_item) % 2 else b"")
    chunks = (
        b"fmt " + len(fmt).to_bytes(4, "little") + fmt
        + b"LIST" + len(list_payload).to_bytes(4, "little") + list_payload
        + b"XTRA" + (3).to_bytes(4, "little") + b"abc\x00"
        + b"data" + len(audio_data).to_bytes(4, "little") + audio_data
    )
    path.write_bytes(b"RIFF" + (len(chunks) + 4).to_bytes(4, "little") + b"WAVE" + chunks)
    report = AudioPlugin().analyze(path)
    riff = report["audio"]["riff_container"]
    assert riff["list_info_metadata"]["IART"] == "Unit Test Artist"
    assert "XTRA" in riff["unknown_chunk_ids"]


def test_autocorrelation_detects_one_millisecond_echo():
    rng = np.random.default_rng(1234)
    sample_rate = 8000
    source = rng.normal(0, 1000, sample_rate * 3)
    delay = round(sample_rate * 0.001)
    delayed = np.zeros_like(source)
    delayed[delay:] = source[:-delay]
    recording = (source + 0.45 * delayed).astype(np.int16)
    result = AudioPlugin._autocorrelation_indicators(recording, sample_rate)
    assert any(abs(item["lag_ms"] - 1.0) <= 0.2 for item in result["candidate_peaks"])


def test_audio_lsb_stream_scanner_finds_printable_payload_and_signature():
    marker = b"%PDF-1.7 Hidden Payload"
    bits = np.unpackbits(np.frombuffer(marker, dtype=np.uint8), bitorder="big")
    low_bytes = (np.arange(bits.size, dtype=np.uint8) & 0xFE) | bits
    result = AudioPlugin._lsb_stream_scan(low_bytes)
    assert any(item["signature"] == "PDF" for item in result["signature_matches"])
    assert any("%PDF-1.7" in item for item in result["printable_runs"])
