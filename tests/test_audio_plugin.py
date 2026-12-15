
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
