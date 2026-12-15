
import wave
from pathlib import Path
from typing import Any

from ...core.plugin_interface import BasePlugin


class AudioPlugin(BasePlugin):
    """Plugin responsible for basic WAV audio analysis."""

    @property
    def name(self) -> str:
        return "Audio Plugin"

    @property
    def supported_formats(self) -> tuple[str, ...]:
        return ("wav",)

    def analyze(self, carrier_path: Path) -> dict[str, Any]:
        """Read basic properties from an uncompressed PCM WAV file."""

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

        if frame_count < 0:
            raise ValueError("The WAV file has an invalid frame count.")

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
                "duration_seconds": round(duration_seconds, 6),
                "compression_type": compression_type,
                "compression_name": compression_name,
                "estimated_bit_rate_bps": estimated_bit_rate_bps,
                "audio_data_bytes": audio_data_bytes,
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
