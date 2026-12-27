from __future__ import annotations

from typing import Any

import numpy as np


class AudioForensicsAnalyzer:
    """Calculate additional descriptive measurements for decoded WAV samples.

    These measurements are indicators for a human reviewer. They do not prove
    that a recording contains hidden information or has been modified.
    """

    @staticmethod
    def analyze_channel(
        channel_samples: np.ndarray,
        sample_rate_hz: int,
        sample_width_bits: int,
    ) -> dict[str, Any]:
        """Return amplitude, clipping, silence-run and frequency-band details."""

        samples = np.asarray(channel_samples, dtype=np.int64)
        if samples.size == 0:
            raise ValueError("Audio channel contains no samples.")
        if sample_rate_hz <= 0:
            raise ValueError("Sample rate must be greater than zero.")
        if sample_width_bits not in (8, 16, 24, 32):
            raise ValueError("Unsupported PCM sample width.")

        values = samples.astype(np.float64)
        absolute_values = np.abs(values)
        maximum_possible = float(1 << (sample_width_bits - 1))
        peak = float(np.max(absolute_values))
        mean_absolute = float(np.mean(absolute_values))
        rms = float(np.sqrt(np.mean(values ** 2)))
        crest_factor = peak / rms if rms > 0 else 0.0

        # A sample at or very near the digital limit may be a clipping
        # indicator. A high value alone does not prove recording distortion.
        clipping_threshold = maximum_possible * 0.999
        clipped_count = int(np.count_nonzero(absolute_values >= clipping_threshold))
        clipped_percentage = (clipped_count / samples.size) * 100.0

        zero_mask = samples == 0
        padded_zero_mask = np.concatenate(([False], zero_mask, [False]))
        transitions = np.flatnonzero(
            padded_zero_mask[1:] != padded_zero_mask[:-1]
        )
        zero_run_lengths = transitions[1::2] - transitions[::2]
        longest_zero_run = (
            int(np.max(zero_run_lengths)) if zero_run_lengths.size else 0
        )

        spectral_flatness = 0.0
        band_energy_percent = {
            "below_250_hz": 0.0,
            "250_to_2000_hz": 0.0,
            "2000_hz_and_above": 0.0,
        }

        if samples.size >= 2 and np.any(values):
            centered = values - float(np.mean(values))
            window = np.hanning(samples.size)
            spectrum = np.abs(np.fft.rfft(centered * window)) ** 2
            frequencies = np.fft.rfftfreq(samples.size, d=1.0 / sample_rate_hz)

            # Exclude DC (zero frequency) from the spectral measurements.
            power = spectrum[1:]
            positive_frequencies = frequencies[1:]
            if power.size and float(np.sum(power)) > 0:
                epsilon = np.finfo(np.float64).tiny
                geometric_mean = float(np.exp(np.mean(np.log(np.maximum(power, epsilon)))))
                arithmetic_mean = float(np.mean(power))
                spectral_flatness = geometric_mean / arithmetic_mean if arithmetic_mean else 0.0

                total_energy = float(np.sum(power))
                band_masks = {
                    "below_250_hz": positive_frequencies < 250.0,
                    "250_to_2000_hz": (positive_frequencies >= 250.0)
                    & (positive_frequencies < 2000.0),
                    "2000_hz_and_above": positive_frequencies >= 2000.0,
                }
                for band_name, mask in band_masks.items():
                    band_energy_percent[band_name] = (
                        float(np.sum(power[mask])) / total_energy
                    ) * 100.0

        # Track short-window signal levels so quiet/noisy regions are visible
        # instead of collapsing the entire recording into one flatness value.
        window_size = max(64, int(round(sample_rate_hz * 0.1)))
        window_records: list[dict[str, float | int]] = []
        window_rms_values: list[float] = []
        max_windows = 500
        hop = max(window_size, int(np.ceil(samples.size / max_windows)))
        for start in range(0, samples.size, hop):
            segment = values[start:start + window_size]
            if segment.size == 0:
                continue
            segment_rms = float(np.sqrt(np.mean(segment ** 2)))
            segment_mean = float(np.mean(segment))
            centered_segment = segment - segment_mean
            segment_flatness = 0.0
            if segment.size >= 16 and np.any(centered_segment):
                power = np.abs(np.fft.rfft(centered_segment * np.hanning(segment.size))) ** 2
                power = power[1:]
                if power.size and float(np.mean(power)) > 0:
                    epsilon = np.finfo(np.float64).tiny
                    segment_flatness = float(
                        np.exp(np.mean(np.log(np.maximum(power, epsilon)))) / np.mean(power)
                    )
            window_rms_values.append(segment_rms)
            window_records.append({
                "start_seconds": round(start / sample_rate_hz, 4),
                "duration_seconds": round(segment.size / sample_rate_hz, 4),
                "rms_amplitude": round(segment_rms, 3),
                "spectral_flatness": round(segment_flatness, 7),
            })
        estimated_noise_floor = (
            float(np.percentile(window_rms_values, 10))
            if window_rms_values else 0.0
        )

        # A phase reversal can appear as strong negative correlation between
        # successive, aligned short windows. This is a cue for review only.
        phase_window = max(128, int(round(sample_rate_hz * 0.25)))
        phase_records: list[dict[str, float | int]] = []
        for start in range(0, samples.size - 2 * phase_window + 1, phase_window):
            left = values[start:start + phase_window]
            right = values[start + phase_window:start + 2 * phase_window]
            left = left - float(np.mean(left))
            right = right - float(np.mean(right))
            denominator = float(np.linalg.norm(left) * np.linalg.norm(right))
            correlation = float(np.dot(left, right) / denominator) if denominator else 0.0
            if correlation <= -0.6:
                phase_records.append({
                    "boundary_seconds": round((start + phase_window) / sample_rate_hz, 5),
                    "adjacent_window_correlation": round(correlation, 7),
                })
                if len(phase_records) >= 100:
                    break

        return {
            "mean_absolute_amplitude": round(mean_absolute, 3),
            "crest_factor": round(crest_factor, 6),
            "clipping_sample_count": clipped_count,
            "clipping_sample_percentage": round(clipped_percentage, 4),
            "longest_exact_zero_run_samples": longest_zero_run,
            "longest_exact_zero_run_seconds": round(
                longest_zero_run / sample_rate_hz, 6
            ),
            "spectral_flatness": round(spectral_flatness, 8),
            "windowed_noise_floor": {
                "window_duration_seconds": round(window_size / sample_rate_hz, 5),
                "window_count": len(window_records),
                "tenth_percentile_rms_estimate": round(estimated_noise_floor, 3),
                "windows": window_records,
                "note": "A low-window RMS estimate is a relative noise-floor indicator, not a calibrated measurement.",
            },
            "phase_discontinuities": {
                "window_duration_seconds": round(phase_window / sample_rate_hz, 5),
                "possible_reversals": phase_records,
                "note": "Strong negative correlation between adjacent windows may indicate a phase reversal; periodic material can create false positives.",
            },
            "frequency_band_energy_percent": {
                name: round(value, 4)
                for name, value in band_energy_percent.items()
            },
            "interpretation_note": (
                "These are descriptive signal measurements, not proof of "
                "concealed content, editing, or tampering."
            ),
        }


def noisy_segments(windows: list[dict], limit: int = 20) -> list[dict[str, float]]:
    """Merge windows that are noise-like *and* stand out from the recording.

    A recording that is noise throughout has no stand-out segment.
    """
    if not windows:
        return []
    median_flatness = float(np.median([w.get("spectral_flatness", 0.0) for w in windows]))
    median_rms = float(np.median([w.get("rms_amplitude", 0.0) for w in windows]))
    segments: list[dict[str, float]] = []
    for window in windows:
        rms = float(window.get("rms_amplitude", 0.0))
        if float(window.get("spectral_flatness", 0.0)) < 0.3 or rms < 50:
            continue
        if median_flatness >= 0.15 and rms <= 3 * median_rms:
            continue
        start = float(window["start_seconds"])
        end = start + float(window["duration_seconds"])
        if segments and start - segments[-1]["end_seconds"] <= 0.05:
            segments[-1]["end_seconds"] = round(end, 4)
        else:
            segments.append({"start_seconds": round(start, 4), "end_seconds": round(end, 4)})
    return segments[:limit]


def echo_evidence(segment: np.ndarray, sample_rate_hz: int) -> tuple[float, float] | None:
    """Return (lag_ms, peak) when a delayed copy survives linear-prediction whitening.

    Whitening removes tones and short-term resonance, which would otherwise
    look like repetition. Highly predictable (tonal) windows are not judged.
    """
    values = np.asarray(segment, dtype=np.float64)
    values = values - values.mean() if values.size else values
    if values.size < 2048 or not np.any(values):
        return None
    # Keep the predictor shorter than the shortest lag being searched (~0.9 ms).
    order = max(8, min(32, int(sample_rate_hz * 0.0008)))
    size = 1 << (2 * values.size - 1).bit_length()
    auto = np.fft.irfft(np.abs(np.fft.rfft(values, size)) ** 2, size)[: order + 1]
    matrix = auto[np.abs(np.subtract.outer(np.arange(order), np.arange(order)))]
    matrix[np.diag_indices(order)] += auto[0] * 1e-9
    try:
        weights = np.linalg.solve(matrix, auto[1:])
    except np.linalg.LinAlgError:
        return None
    predicted = np.convolve(values, np.concatenate(([0.0], weights)))[: values.size]
    residual = (values - predicted)[order:]
    energy = float(np.dot(residual, residual))
    if energy <= float(auto[0]) * 1e-3:
        return None
    correlation = np.fft.irfft(np.abs(np.fft.rfft(residual, size)) ** 2, size) / energy
    low = max(order + 1, int(sample_rate_hz * 0.0009))
    high = min(int(sample_rate_hz * 0.5), residual.size // 2)
    if high <= low:
        return None
    lag = low + int(np.argmax(correlation[low:high]))
    peak = float(correlation[lag])
    if peak < 0.2 or peak < 6 / np.sqrt(residual.size):
        return None
    return round(lag / sample_rate_hz * 1000, 3), round(peak, 4)
