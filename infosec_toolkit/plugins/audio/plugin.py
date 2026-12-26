from __future__ import annotations

import wave
from pathlib import Path
from typing import Any

import numpy as np

from ...core.audio_forensics import AudioForensicsAnalyzer
from ...core.audio_payload import AudioPayloadProcessor
from ...core.payload_workflow import embed_with_processor, extract_with_processor
from ...core.plugin_interface import BasePlugin


class AudioPlugin(BasePlugin):
    """Forensic analysis and payload processing for integer-PCM WAV files."""

    @property
    def name(self) -> str:
        return "Audio Plugin"

    @property
    def supported_formats(self) -> tuple[str, ...]:
        return ("wav",)

    def detect_format(self, carrier_path: Path) -> str | None:
        try:
            with Path(carrier_path).open("rb") as stream:
                header = stream.read(12)
            return "wav" if header[:4] == b"RIFF" and header[8:12] == b"WAVE" else None
        except OSError:
            return None

    @staticmethod
    def _decode_pcm_samples(raw_audio: bytes, sample_width_bytes: int) -> np.ndarray:
        if sample_width_bytes == 1:
            return np.frombuffer(raw_audio, dtype=np.uint8).astype(np.int16) - 128
        if sample_width_bytes == 2:
            return np.frombuffer(raw_audio, dtype="<i2").astype(np.int64)
        if sample_width_bytes == 3:
            byte_values = np.frombuffer(raw_audio, dtype=np.uint8)
            if byte_values.size % 3:
                raise ValueError("Incomplete 24-bit PCM sample data.")
            triplets = byte_values.reshape(-1, 3).astype(np.int64)
            samples = triplets[:, 0] | (triplets[:, 1] << 8) | (triplets[:, 2] << 16)
            negative = (samples & 0x800000) != 0
            samples[negative] -= 1 << 24
            return samples
        if sample_width_bytes == 4:
            return np.frombuffer(raw_audio, dtype="<i4").astype(np.int64)
        raise ValueError("Unsupported PCM sample width.")

    @staticmethod
    def _lsb_analysis(raw_channel_bytes: np.ndarray) -> dict[str, Any]:
        """Inspect the actual least-significant bit of each little-endian sample."""
        low_bytes = np.asarray(raw_channel_bytes, dtype=np.uint8)
        bits = low_bytes & 1
        total = int(bits.size)
        ones = int(bits.sum())
        transitions = int(np.count_nonzero(bits[1:] != bits[:-1])) if total > 1 else 0
        return {
            "sample_count": total,
            "zero_bits": total - ones,
            "one_bits": ones,
            "one_percentage": round(ones / total * 100, 5) if total else 0.0,
            "adjacent_transitions": transitions,
            "transition_rate": round(transitions / max(1, total - 1), 7),
            "interpretation": (
                "LSB distribution is a screening measurement. Natural audio can also "
                "produce unusual values; it is not proof of steganography."
            ),
        }

    @staticmethod
    def _autocorrelation_indicators(samples: np.ndarray, sample_rate_hz: int) -> dict[str, Any]:
        """Find broad repeated-signal peaks without claiming echo detection certainty."""
        values = np.asarray(samples, dtype=np.float64)
        if values.size < 64 or not np.any(values):
            return {
                "method": "FFT-based normalized autocorrelation",
                "possible_repetition_lag_ms": None,
                "normalized_peak": None,
                "note": "Not enough non-silent samples for a stable estimate.",
            }
        if values.size > 32768:
            indices = np.linspace(0, values.size - 1, 32768, dtype=np.int64)
            values = values[indices]
            effective_rate = sample_rate_hz * (values.size / samples.size)
        else:
            effective_rate = float(sample_rate_hz)
        values -= float(np.mean(values))
        if float(np.std(values)) == 0:
            return {
                "method": "FFT-based normalized autocorrelation",
                "possible_repetition_lag_ms": None,
                "normalized_peak": None,
                "note": "Signal is constant; no repetition estimate is available.",
            }
        fft_size = 1 << (2 * values.size - 1).bit_length()
        spectrum = np.fft.rfft(values, n=fft_size)
        autocorrelation = np.fft.irfft(spectrum * np.conjugate(spectrum), n=fft_size)[: values.size]
        if autocorrelation[0] <= 0:
            peak_value = None
            peak_lag = None
        else:
            normalized = autocorrelation / autocorrelation[0]
            minimum_lag = max(1, int(effective_rate * 0.02))
            maximum_lag = min(values.size - 1, int(effective_rate * 0.5))
            if maximum_lag <= minimum_lag:
                peak_value = None
                peak_lag = None
            else:
                segment = normalized[minimum_lag : maximum_lag + 1]
                position = int(np.argmax(segment))
                peak_lag = minimum_lag + position
                peak_value = float(segment[position])
        return {
            "method": "FFT-based normalized autocorrelation",
            "possible_repetition_lag_ms": round(peak_lag / effective_rate * 1000, 3) if peak_lag else None,
            "normalized_peak": round(peak_value, 7) if peak_value is not None else None,
            "note": "Periodic music, speech and environmental sounds can produce peaks. This is an indicator, not proof of an echo or hidden message.",
        }

    @staticmethod
    def _channel_relationships(samples_by_frame: np.ndarray, sample_rate_hz: int) -> dict[str, Any]:
        if samples_by_frame.shape[1] < 2:
            return {"available": False, "note": "Channel comparison requires stereo or multichannel audio."}
        matrix = samples_by_frame.astype(np.float64)
        step = max(1, int(np.ceil(matrix.shape[0] / 100_000)))
        if step > 1:
            matrix = matrix[::step][:100_000]
        effective_sample_rate = sample_rate_hz / step
        results: dict[str, Any] = {
            "available": True,
            "pairs": [],
            "analysis_sampling_step": step,
            "effective_sample_rate_hz": round(effective_sample_rate, 5),
        }
        for left in range(matrix.shape[1]):
            for right in range(left + 1, matrix.shape[1]):
                a, b = matrix[:, left], matrix[:, right]
                correlation = float(np.corrcoef(a, b)[0, 1]) if np.std(a) and np.std(b) else None
                phase_delay_samples = None
                cross_correlation_peak = None
                centered_a = a - float(np.mean(a))
                centered_b = b - float(np.mean(b))
                if np.any(centered_a) and np.any(centered_b) and centered_a.size >= 32:
                    fft_size = 1 << (2 * centered_a.size - 1).bit_length()
                    cross = np.fft.irfft(
                        np.fft.rfft(centered_a, n=fft_size)
                        * np.conjugate(np.fft.rfft(centered_b, n=fft_size)),
                        n=fft_size,
                    )
                    max_lag = min(centered_a.size - 1, 2048)
                    lags = np.concatenate((cross[-max_lag:], cross[:max_lag + 1]))
                    lag_values = np.arange(-max_lag, max_lag + 1)
                    norm = float(np.sqrt(np.sum(centered_a ** 2) * np.sum(centered_b ** 2)))
                    if norm > 0 and lags.size:
                        peak_index = int(np.argmax(np.abs(lags)))
                        phase_delay_samples = int(lag_values[peak_index])
                        cross_correlation_peak = float(lags[peak_index] / norm)
                results["pairs"].append({
                    "channel_a": left + 1,
                    "channel_b": right + 1,
                    "correlation": round(correlation, 7) if correlation is not None and np.isfinite(correlation) else None,
                    "estimated_relative_delay_samples": phase_delay_samples,
                    "normalized_cross_correlation_peak": round(cross_correlation_peak, 7) if cross_correlation_peak is not None else None,
                    "estimated_relative_delay_ms": round(phase_delay_samples / effective_sample_rate * 1000, 5) if phase_delay_samples is not None else None,
                    "relationship": (
                        "strongly similar" if correlation is not None and correlation > 0.8
                        else "strongly opposite" if correlation is not None and correlation < -0.8
                        else "weak or moderate correlation" if correlation is not None
                        else "constant channel; correlation unavailable"
                    ),
                })
        return results

    def _analyze_channel(
        self,
        channel_samples: np.ndarray,
        raw_sample_low_bytes: np.ndarray,
        sample_rate_hz: int,
        sample_width_bits: int,
    ) -> dict[str, Any]:
        samples = channel_samples.astype(np.int64)
        samples_float = samples.astype(np.float64)
        sample_count = int(samples.size)
        if sample_count == 0:
            raise ValueError("Audio channel contains no samples.")

        minimum_value = int(np.min(samples))
        maximum_value = int(np.max(samples))
        mean_amplitude = float(np.mean(samples_float))
        rms_amplitude = float(np.sqrt(np.mean(samples_float ** 2)))
        peak_amplitude = int(np.max(np.abs(samples)))
        maximum_possible_amplitude = 1 << (sample_width_bits - 1)
        normalized_peak = peak_amplitude / maximum_possible_amplitude
        zero_count = int(np.count_nonzero(samples == 0))
        full_scale_count = int(np.count_nonzero(
            (samples == -maximum_possible_amplitude)
            | (samples == maximum_possible_amplitude - 1)
        ))
        zero_crossings = int(np.count_nonzero(np.signbit(samples[1:]) != np.signbit(samples[:-1]))) if sample_count > 1 else 0
        zero_crossing_rate = zero_crossings / max(1, sample_count - 1)

        dominant_frequency_hz = None
        spectral_centroid_hz = None
        spectral_rolloff_85_hz = None
        band_energy_percent = {"below_250_hz": 0.0, "250_to_2000_hz": 0.0, "2000_hz_and_above": 0.0}
        spectral_flatness = 0.0
        if sample_count >= 2 and np.any(samples_float):
            centered = samples_float - mean_amplitude
            window = np.hanning(sample_count)
            magnitudes = np.abs(np.fft.rfft(centered * window))
            frequencies = np.fft.rfftfreq(sample_count, d=1.0 / sample_rate_hz)
            positive_frequencies = frequencies[1:]
            positive_magnitudes = magnitudes[1:]
            total_magnitude = float(positive_magnitudes.sum())
            if positive_magnitudes.size and total_magnitude > 0:
                dominant_frequency_hz = float(positive_frequencies[int(np.argmax(positive_magnitudes))])
                spectral_centroid_hz = float(np.sum(positive_frequencies * positive_magnitudes) / total_magnitude)
                cumulative = np.cumsum(positive_magnitudes)
                rolloff_index = min(int(np.searchsorted(cumulative, total_magnitude * 0.85)), positive_frequencies.size - 1)
                spectral_rolloff_85_hz = float(positive_frequencies[rolloff_index])
                power = positive_magnitudes ** 2
                if np.sum(power) > 0:
                    epsilon = np.finfo(np.float64).tiny
                    spectral_flatness = float(np.exp(np.mean(np.log(np.maximum(power, epsilon)))) / np.mean(power))
                    total_power = float(power.sum())
                    bands = {
                        "below_250_hz": positive_frequencies < 250,
                        "250_to_2000_hz": (positive_frequencies >= 250) & (positive_frequencies < 2000),
                        "2000_hz_and_above": positive_frequencies >= 2000,
                    }
                    band_energy_percent = {
                        name: float(power[mask].sum() / total_power * 100)
                        for name, mask in bands.items()
                    }

        forensic = AudioForensicsAnalyzer.analyze_channel(samples, sample_rate_hz, sample_width_bits)
        return {
            "sample_count": sample_count,
            "minimum_sample_value": minimum_value,
            "maximum_sample_value": maximum_value,
            "mean_amplitude": round(mean_amplitude, 5),
            "rms_amplitude": round(rms_amplitude, 5),
            "peak_amplitude": peak_amplitude,
            "normalized_peak_amplitude": round(normalized_peak, 7),
            "exact_zero_sample_count": zero_count,
            "exact_zero_sample_percentage": round(zero_count / sample_count * 100, 5),
            "samples_at_full_scale": full_scale_count,
            "zero_crossings": zero_crossings,
            "zero_crossing_rate": round(zero_crossing_rate, 7),
            "dominant_frequency_hz": round(dominant_frequency_hz, 4) if dominant_frequency_hz is not None else None,
            "spectral_centroid_hz": round(spectral_centroid_hz, 4) if spectral_centroid_hz is not None else None,
            "spectral_rolloff_85_percent_hz": round(spectral_rolloff_85_hz, 4) if spectral_rolloff_85_hz is not None else None,
            "frequency_band_energy_percent": {k: round(v, 5) for k, v in band_energy_percent.items()},
            "spectral_flatness": round(spectral_flatness, 8),
            "lsb_analysis": self._lsb_analysis(raw_sample_low_bytes),
            "additional_forensics": forensic,
            "autocorrelation": self._autocorrelation_indicators(samples, sample_rate_hz),
        }

    def analyze(self, carrier_path: Path) -> dict[str, Any]:
        carrier_path = Path(carrier_path)
        if not carrier_path.exists():
            raise FileNotFoundError(f"File not found: {carrier_path}")
        if not carrier_path.is_file():
            raise ValueError("The supplied path is not a file.")
        try:
            with wave.open(str(carrier_path), "rb") as audio_file:
                channel_count = audio_file.getnchannels()
                sample_width_bytes = audio_file.getsampwidth()
                sample_rate_hz = audio_file.getframerate()
                frame_count = audio_file.getnframes()
                compression_type = audio_file.getcomptype()
                compression_name = audio_file.getcompname()
                raw_audio = audio_file.readframes(frame_count)
        except (wave.Error, EOFError, OSError) as error:
            raise ValueError("The file is not a valid readable WAV audio file.") from error

        if compression_type != "NONE":
            raise ValueError("Only uncompressed PCM WAV files are supported currently.")
        if channel_count <= 0:
            raise ValueError("The WAV file has an invalid channel count.")
        if sample_width_bytes not in (1, 2, 3, 4):
            raise ValueError("The WAV file has an unsupported sample width.")
        if sample_rate_hz <= 0:
            raise ValueError("The WAV file has an invalid sample rate.")
        if frame_count <= 0:
            raise ValueError("The WAV file contains no audio frames.")

        sample_width_bits = sample_width_bytes * 8
        duration = frame_count / sample_rate_hz
        expected_bytes = frame_count * channel_count * sample_width_bytes
        if len(raw_audio) != expected_bytes:
            raise ValueError("The WAV audio sample data is incomplete.")
        samples = self._decode_pcm_samples(raw_audio, sample_width_bytes)
        if samples.size != frame_count * channel_count:
            raise ValueError("The WAV sample count does not match its header.")
        samples_by_frame = samples.reshape(frame_count, channel_count)
        raw_bytes_by_frame = np.frombuffer(raw_audio, dtype=np.uint8).reshape(frame_count, channel_count, sample_width_bytes)

        channel_results: dict[str, dict[str, Any]] = {}
        for index in range(channel_count):
            channel_results[f"channel_{index + 1}"] = self._analyze_channel(
                samples_by_frame[:, index],
                raw_bytes_by_frame[:, index, 0],
                sample_rate_hz,
                sample_width_bits,
            )

        warnings: list[str] = []
        if sample_rate_hz < 8000:
            warnings.append("Sample rate is below 8 kHz; high-frequency content cannot be represented.")
        if sample_rate_hz > 192000:
            warnings.append("Sample rate is unusually high; verify the WAV header and intended recording format.")
        if sample_width_bits not in (8, 16, 24, 32):
            warnings.append("Unexpected PCM sample width.")

        return {
            "file_name": carrier_path.name,
            "format": "wav",
            "file_size_bytes": carrier_path.stat().st_size,
            "audio": {
                "channel_count": channel_count,
                "sample_width_bytes": sample_width_bytes,
                "sample_width_bits": sample_width_bits,
                "sample_rate_hz": sample_rate_hz,
                "frame_count": frame_count,
                "duration_seconds": round(duration, 7),
                "compression_type": compression_type,
                "compression_name": compression_name,
                "estimated_bit_rate_bps": sample_rate_hz * channel_count * sample_width_bits,
                "audio_data_bytes": expected_bytes,
                "sample_rate_assessment": "common rate" if 8000 <= sample_rate_hz <= 192000 else "unusual rate; review warning",
            },
            "signal_analysis": {
                "sample_count_per_channel": frame_count,
                "channels": channel_results,
                "channel_relationships": self._channel_relationships(samples_by_frame, sample_rate_hz),
                "warnings": warnings,
                "interpretation_note": "Frequency, phase relationship, autocorrelation and LSB statistics are descriptive indicators. They do not independently prove hidden data, editing or tampering.",
            },
        }

    def embed(self, carrier_path: Path, payload_path: Path, output_path: Path, password: str | None = None) -> Path:
        return embed_with_processor(AudioPayloadProcessor, carrier_path, payload_path, output_path, password)

    def extract(self, carrier_path: Path, output_dir: Path, password: str | None = None) -> Path:
        return extract_with_processor(AudioPayloadProcessor, carrier_path, output_dir, password)
