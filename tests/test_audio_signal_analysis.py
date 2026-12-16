
import math
import wave

import numpy as np
import pytest

from infosec_toolkit.plugins.audio.plugin import AudioPlugin


def write_wav(
    file_path,
    raw_audio,
    channel_count=1,
    sample_width_bytes=2,
    sample_rate_hz=8000,
):
    with wave.open(str(file_path), "wb") as audio_file:
        audio_file.setnchannels(channel_count)
        audio_file.setsampwidth(sample_width_bytes)
        audio_file.setframerate(sample_rate_hz)
        audio_file.writeframes(raw_audio)


def test_detects_440_hz_tone(tmp_path):
    audio_path = tmp_path / "tone.wav"

    sample_rate = 8000
    sample_count = 8000

    time_values = np.arange(sample_count) / sample_rate

    samples = (
        12000 * np.sin(2 * math.pi * 440 * time_values)
    ).astype("<i2")

    write_wav(audio_path, samples.tobytes())

    result = AudioPlugin().analyze(audio_path)

    channel = result["signal_analysis"]["channels"]["channel_1"]

    assert channel["sample_count"] == 8000
    assert channel["peak_amplitude"] > 0
    assert abs(channel["dominant_frequency_hz"] - 440) <= 1
    assert channel["spectral_centroid_hz"] > 0


def test_silence_has_no_dominant_frequency(tmp_path):
    audio_path = tmp_path / "silence.wav"

    samples = np.zeros(800, dtype="<i2")

    write_wav(audio_path, samples.tobytes())

    result = AudioPlugin().analyze(audio_path)

    channel = result["signal_analysis"]["channels"]["channel_1"]

    assert channel["minimum_sample_value"] == 0
    assert channel["maximum_sample_value"] == 0
    assert channel["rms_amplitude"] == 0
    assert channel["exact_zero_sample_count"] == 800
    assert channel["exact_zero_sample_percentage"] == 100
    assert channel["dominant_frequency_hz"] is None
    assert channel["spectral_centroid_hz"] is None


def test_stereo_channels_are_analyzed_separately(tmp_path):
    audio_path = tmp_path / "stereo.wav"

    sample_rate = 8000
    sample_count = 4000

    time_values = np.arange(sample_count) / sample_rate

    left_channel = (
        10000 * np.sin(2 * math.pi * 440 * time_values)
    )

    right_channel = (
        10000 * np.sin(2 * math.pi * 880 * time_values)
    )

    stereo_samples = np.column_stack(
        (left_channel, right_channel)
    ).astype("<i2")

    write_wav(
        audio_path,
        stereo_samples.tobytes(),
        channel_count=2,
    )

    result = AudioPlugin().analyze(audio_path)

    channels = result["signal_analysis"]["channels"]

    left_frequency = channels["channel_1"]["dominant_frequency_hz"]
    right_frequency = channels["channel_2"]["dominant_frequency_hz"]

    assert abs(left_frequency - 440) <= 2
    assert abs(right_frequency - 880) <= 2


def test_eight_bit_pcm_decoding(tmp_path):
    audio_path = tmp_path / "eight_bit.wav"

    raw_audio = bytes([128, 127, 129, 130])

    write_wav(
        audio_path,
        raw_audio,
        sample_width_bytes=1,
    )

    result = AudioPlugin().analyze(audio_path)

    channel = result["signal_analysis"]["channels"]["channel_1"]

    assert channel["minimum_sample_value"] == -1
    assert channel["maximum_sample_value"] == 2


def test_24_bit_pcm_decoding(tmp_path):
    audio_path = tmp_path / "24_bit.wav"

    sample_values = [
        -8388608,
        -1,
        0,
        1,
        8388607,
    ]

    raw_audio = bytearray()

    for value in sample_values:
        encoded_value = value & 0xFFFFFF
        raw_audio.extend(encoded_value.to_bytes(3, "little"))

    write_wav(
        audio_path,
        bytes(raw_audio),
        sample_width_bytes=3,
    )

    result = AudioPlugin().analyze(audio_path)

    channel = result["signal_analysis"]["channels"]["channel_1"]

    assert channel["minimum_sample_value"] == -8388608
    assert channel["maximum_sample_value"] == 8388607


def test_32_bit_pcm_decoding(tmp_path):
    audio_path = tmp_path / "32_bit.wav"

    samples = np.array(
        [-2147483648, 0, 2147483647],
        dtype="<i4",
    )

    write_wav(
        audio_path,
        samples.tobytes(),
        sample_width_bytes=4,
    )

    result = AudioPlugin().analyze(audio_path)

    channel = result["signal_analysis"]["channels"]["channel_1"]

    assert channel["minimum_sample_value"] == -2147483648
    assert channel["maximum_sample_value"] == 2147483647


def test_empty_wav_is_rejected(tmp_path):
    audio_path = tmp_path / "empty.wav"

    write_wav(audio_path, b"")

    with pytest.raises(ValueError, match="no audio frames"):
        AudioPlugin().analyze(audio_path)
