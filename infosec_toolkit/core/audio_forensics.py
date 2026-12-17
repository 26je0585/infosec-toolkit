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
            "frequency_band_energy_percent": {
                name: round(value, 4)
                for name, value in band_energy_percent.items()
            },
            "interpretation_note": (
                "These are descriptive signal measurements, not proof of "
                "concealed content, editing, or tampering."
            ),
        }
