
import wave
from pathlib import Path
from typing import Any

import numpy as np

from ...core.plugin_interface import BasePlugin


class AudioPlugin(BasePlugin):
    """Plugin responsible for WAV audio analysis."""

    @property
    def name(self) -> str:
        return "Audio Plugin"

    @property
    def supported_formats(self) -> tuple[str, ...]:
        return ("wav",)

    @staticmethod
    def _decode_pcm_samples(
        raw_audio: bytes,
        sample_width_bytes: int,
    ) -> np.ndarray:
        """Convert raw PCM bytes into signed numerical samples."""

        if sample_width_bytes == 1:
            # 8-bit PCM is unsigned, so move its midpoint to zero.
            return (
                np.frombuffer(raw_audio, dtype=np.uint8)
                .astype(np.int16)
                - 128
            )

        if sample_width_bytes == 2:
            return np.frombuffer(
                raw_audio,
                dtype="<i2",
            ).astype(np.int64)

        if sample_width_bytes == 3:
            # A 24-bit sample uses three bytes.
            byte_values = np.frombuffer(
                raw_audio,
                dtype=np.uint8,
            )

            if byte_values.size % 3 != 0:
                raise ValueError("Incomplete 24-bit PCM sample data.")

            triplets = byte_values.reshape(-1, 3).astype(np.int64)

            samples = (
                triplets[:, 0]
                | (triplets[:, 1] << 8)
                | (triplets[:, 2] << 16)
            )

            # Convert 24-bit two's-complement values to signed values.
            negative_mask = (samples & 0x800000) != 0
            samples[negative_mask] -= 1 << 24

            return samples

        if sample_width_bytes == 4:
            return np.frombuffer(
                raw_audio,
                dtype="<i4",
            ).astype(np.int64)

        raise ValueError("Unsupported PCM sample width.")

    @staticmethod
    def _analyze_channel(
        channel_samples: np.ndarray,
        sample_rate_hz: int,
        sample_width_bits: int,
    ) -> dict[str, Any]:
        """Calculate amplitude and frequency measurements for one channel."""

        samples = channel_samples.astype(np.int64)
        samples_float = samples.astype(np.float64)

        sample_count = int(samples.size)

        minimum_value = int(np.min(samples))
        maximum_value = int(np.max(samples))

        mean_amplitude = float(np.mean(samples_float))

        rms_amplitude = float(
            np.sqrt(np.mean(samples_float ** 2))
        )

        peak_amplitude = int(
            np.max(np.abs(samples))
        )

        maximum_possible_amplitude = 1 << (
            sample_width_bits - 1
        )

        normalized_peak = (
            peak_amplitude / maximum_possible_amplitude
        )

        exact_zero_count = int(
            np.count_nonzero(samples == 0)
        )

        exact_zero_percentage = (
            exact_zero_count / sample_count
        ) * 100

        full_scale_count = int(
            np.count_nonzero(
                (samples == -maximum_possible_amplitude)
                | (
                    samples == maximum_possible_amplitude - 1
                )
            )
        )

        if sample_count > 1:
            zero_crossings = int(
                np.count_nonzero(
                    np.signbit(samples[1:])
                    != np.signbit(samples[:-1])
                )
            )

            zero_crossing_rate = (
                zero_crossings / (sample_count - 1)
            )
        else:
            zero_crossing_rate = 0.0

        # Remove the average value before examining frequencies.
        centered_samples = samples_float - mean_amplitude

        dominant_frequency_hz = None
        spectral_centroid_hz = None

        frequency_resolution_hz = (
            sample_rate_hz / sample_count
        )

        if (
            sample_count >= 2
            and np.max(np.abs(centered_samples)) > 0
        ):
            window = np.hanning(sample_count)

            spectrum = np.abs(
                np.fft.rfft(centered_samples * window)
            )

            frequencies = np.fft.rfftfreq(
                sample_count,
                d=1 / sample_rate_hz,
            )

            # Ignore the zero-frequency (DC) component.
            positive_frequencies = frequencies[1:]
            positive_magnitudes = spectrum[1:]

            total_magnitude = float(
                np.sum(positive_magnitudes)
            )

            if (
                positive_magnitudes.size > 0
                and total_magnitude > 0
            ):
                strongest_index = int(
                    np.argmax(positive_magnitudes)
                )

                dominant_frequency_hz = float(
                    positive_frequencies[strongest_index]
                )

                spectral_centroid_hz = float(
                    np.sum(
                        positive_frequencies
                        * positive_magnitudes
                    )
                    / total_magnitude
                )

        return {
            "sample_count": sample_count,
            "minimum_sample_value": minimum_value,
            "maximum_sample_value": maximum_value,
            "mean_amplitude": round(mean_amplitude, 3),
            "rms_amplitude": round(rms_amplitude, 3),
            "peak_amplitude": peak_amplitude,
            "normalized_peak_amplitude": round(
                normalized_peak,
                6,
            ),
            "exact_zero_sample_count": exact_zero_count,
            "exact_zero_sample_percentage": round(
                exact_zero_percentage,
                3,
            ),
            "samples_at_full_scale": full_scale_count,
            "zero_crossing_rate": round(
                zero_crossing_rate,
                6,
            ),
            "dominant_frequency_hz": (
                round(dominant_frequency_hz, 2)
                if dominant_frequency_hz is not None
                else None
            ),
            "spectral_centroid_hz": (
                round(spectral_centroid_hz, 2)
                if spectral_centroid_hz is not None
                else None
            ),
            "frequency_resolution_hz": round(
                frequency_resolution_hz,
                3,
            ),
        }

    def analyze(self, carrier_path: Path) -> dict[str, Any]:
        """Inspect WAV properties and analyze its decoded PCM samples."""

        if not carrier_path.exists():
            raise FileNotFoundError(
                f"File not found: {carrier_path}"
            )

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
            raise ValueError(
                "The file is not a valid readable WAV audio file."
            ) from error

        if compression_type != "NONE":
            raise ValueError(
                "Only uncompressed PCM WAV files are supported currently."
            )

        if channel_count <= 0:
            raise ValueError("The WAV file has an invalid channel count.")

        if sample_width_bytes not in (1, 2, 3, 4):
            raise ValueError("The WAV file has an unsupported sample width.")

        if sample_rate_hz <= 0:
            raise ValueError("The WAV file has an invalid sample rate.")

        if frame_count <= 0:
            raise ValueError("The WAV file contains no audio frames.")

        sample_width_bits = sample_width_bytes * 8

        duration_seconds = frame_count / sample_rate_hz

        estimated_bit_rate_bps = (
            sample_rate_hz
            * channel_count
            * sample_width_bits
        )

        audio_data_bytes = (
            frame_count
            * channel_count
            * sample_width_bytes
        )

        if len(raw_audio) != audio_data_bytes:
            raise ValueError(
                "The WAV audio sample data is incomplete."
            )

        samples = self._decode_pcm_samples(
            raw_audio,
            sample_width_bytes,
        )

        if samples.size != frame_count * channel_count:
            raise ValueError(
                "The WAV sample count does not match its header."
            )

        # Each row represents one frame.
        # Each column represents one audio channel.
        samples_by_frame = samples.reshape(
            frame_count,
            channel_count,
        )

        channel_results = {}

        for channel_index in range(channel_count):
            channel_name = f"channel_{channel_index + 1}"

            channel_results[channel_name] = (
                self._analyze_channel(
                    samples_by_frame[:, channel_index],
                    sample_rate_hz,
                    sample_width_bits,
                )
            )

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
                "duration_seconds": round(
                    duration_seconds,
                    6,
                ),
                "compression_type": compression_type,
                "compression_name": compression_name,
                "estimated_bit_rate_bps": estimated_bit_rate_bps,
                "audio_data_bytes": audio_data_bytes,
            },
            "signal_analysis": {
                "sample_count_per_channel": frame_count,
                "channels": channel_results,
                "interpretation_note": (
                    "Signal measurements describe decoded PCM samples. "
                    "They do not independently prove hidden information "
                    "or file tampering."
                ),
            },
        }

    def embed(
        self,
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
        password: str | None = None,
    ) -> Path:
        raise NotImplementedError(
            "Audio embedding will be implemented in a later phase."
        )

    def extract(
        self,
        carrier_path: Path,
        output_dir: Path,
        password: str | None = None,
    ) -> Path:
        raise NotImplementedError(
            "Audio extraction will be implemented in a later phase."
        )
