import numpy as np

from infosec_toolkit.core.audio_forensics import AudioForensicsAnalyzer


def test_tone_has_signal_measurements():
    sample_rate = 8000
    times = np.arange(sample_rate) / sample_rate
    samples = (12_000 * np.sin(2 * np.pi * 440 * times)).astype(np.int16)
    result = AudioForensicsAnalyzer.analyze_channel(samples, sample_rate, 16)

    assert result["mean_absolute_amplitude"] > 0
    assert result["crest_factor"] > 1
    assert result["spectral_flatness"] >= 0
    assert sum(result["frequency_band_energy_percent"].values()) > 99


def test_silence_has_a_full_length_zero_run():
    samples = np.zeros(1200, dtype=np.int16)
    result = AudioForensicsAnalyzer.analyze_channel(samples, 8000, 16)

    assert result["longest_exact_zero_run_samples"] == 1200
    assert result["longest_exact_zero_run_seconds"] == 0.15
    assert result["clipping_sample_count"] == 0
    assert result["spectral_flatness"] == 0


def test_near_full_scale_samples_are_counted_as_clipping_indicators():
    samples = np.array([0, 32767, -32768, 100, -100], dtype=np.int16)
    result = AudioForensicsAnalyzer.analyze_channel(samples, 8000, 16)

    assert result["clipping_sample_count"] == 2
    assert result["clipping_sample_percentage"] == 40.0


def test_zero_run_between_nonzero_samples_is_measured():
    samples = np.array([10, 0, 0, 0, -10, 0], dtype=np.int16)
    result = AudioForensicsAnalyzer.analyze_channel(samples, 8000, 16)

    assert result["longest_exact_zero_run_samples"] == 3
    assert result["longest_exact_zero_run_seconds"] == 0.000375
