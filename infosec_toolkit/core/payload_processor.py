from __future__ import annotations

from pathlib import Path

from .audio_payload import AudioPayloadProcessor
from .document_payload import DocumentPayloadProcessor
from .file_detector import FileDetector
from .text_payload import TextPayloadProcessor


class PayloadProcessor:
    """Validate a carrier's real format, then dispatch its payload operation."""

    SUPPORTED_FORMATS = {
        "png",
        "bmp",
        "wav",
        "txt",
        "pdf",
        "docx",
    }

    @classmethod
    def _detect_carrier_format(cls, carrier_path: Path) -> str:
        carrier_path = Path(carrier_path)

        detected_format = FileDetector().detect(carrier_path)

        if detected_format not in cls.SUPPORTED_FORMATS:
            raise ValueError(
                "Supported carrier formats: PNG, BMP, WAV, TXT, PDF and DOCX."
            )

        expected_suffix = f".{detected_format}"

        if carrier_path.suffix.lower() != expected_suffix:
            raise ValueError(
                f"Carrier contents are identified as {detected_format.upper()}, "
                f"but the filename extension is "
                f"{carrier_path.suffix or '(none)'}. "
                f"Use the {expected_suffix} extension."
            )

        return detected_format

    @classmethod
    def embed(
        cls,
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
    ) -> Path:
        carrier_path = Path(carrier_path)
        payload_path = Path(payload_path)
        output_path = Path(output_path)

        file_format = cls._detect_carrier_format(carrier_path)

        if file_format in {"png", "bmp"}:
            from .image_payload import ImagePayloadProcessor

            return ImagePayloadProcessor.embed(
                carrier_path,
                payload_path,
                output_path,
            )

        if file_format == "wav":
            return AudioPayloadProcessor.embed(
                carrier_path,
                payload_path,
                output_path,
            )

        if file_format == "txt":
            return TextPayloadProcessor.embed(
                carrier_path,
                payload_path,
                output_path,
            )

        return DocumentPayloadProcessor.embed(
            carrier_path,
            payload_path,
            output_path,
        )

    @classmethod
    def extract(
        cls,
        carrier_path: Path,
        output_dir: Path,
    ) -> Path:
        carrier_path = Path(carrier_path)
        output_dir = Path(output_dir)

        file_format = cls._detect_carrier_format(carrier_path)

        if file_format in {"png", "bmp"}:
            from .image_payload import ImagePayloadProcessor

            return ImagePayloadProcessor.extract(
                carrier_path,
                output_dir,
            )

        if file_format == "wav":
            return AudioPayloadProcessor.extract(
                carrier_path,
                output_dir,
            )

        if file_format == "txt":
            return TextPayloadProcessor.extract(
                carrier_path,
                output_dir,
            )

        return DocumentPayloadProcessor.extract(
            carrier_path,
            output_dir,
        )