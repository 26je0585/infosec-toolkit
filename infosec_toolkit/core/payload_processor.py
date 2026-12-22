
from __future__ import annotations

import tempfile
from pathlib import Path

from .audio_payload import AudioPayloadProcessor
from .document_payload import DocumentPayloadProcessor
from .file_detector import FileDetector
from .payload_codec import PayloadCodec
from .payload_crypto import PayloadCrypto, PasswordRequiredError
from .text_payload import TextPayloadProcessor


class PayloadProcessor:
    """Detect, dispatch and optionally protect payloads for all carriers."""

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
    def _embed_with_plugin(
        cls,
        file_format: str,
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
        placement_password: str | None = None,
    ) -> Path:

        if file_format in {"png", "bmp"}:
            from .image_payload import ImagePayloadProcessor

            return ImagePayloadProcessor.embed(
                carrier_path,
                payload_path,
                output_path,
                placement_password=placement_password,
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
    def _extract_with_plugin(
        cls,
        file_format: str,
        carrier_path: Path,
        output_dir: Path,
        placement_password: str | None = None,
    ) -> Path:

        if file_format in {"png", "bmp"}:
            from .image_payload import ImagePayloadProcessor

            return ImagePayloadProcessor.extract(
                carrier_path,
                output_dir,
                placement_password=placement_password,
            )

        if file_format == "wav":
            result = AudioPayloadProcessor.extract(
                carrier_path,
                output_dir,
            )

            # The existing WAV processor may return None after writing.
            if isinstance(result, Path):
                return result

            created_files = [
                item for item in output_dir.iterdir()
                if item.is_file()
            ]

            if len(created_files) != 1:
                raise ValueError(
                    "Could not uniquely identify the recovered WAV payload."
                )

            return created_files[0]

        if file_format == "txt":
            return TextPayloadProcessor.extract(
                carrier_path,
                output_dir,
            )

        return DocumentPayloadProcessor.extract(
            carrier_path,
            output_dir,
        )

    @classmethod
    def _write_recovered_file(
        cls,
        filename: str,
        content: bytes,
        output_dir: Path,
    ) -> Path:

        PayloadCodec._validate_filename(filename)

        output_dir = Path(output_dir)
        output_dir.mkdir(
            parents=True,
            exist_ok=True,
        )

        output_path = output_dir / filename

        if output_path.exists():
            raise FileExistsError(
                f"Recovered file already exists: {output_path}"
            )

        with output_path.open("xb") as output_file:
            output_file.write(content)

        return output_path

    @classmethod
    def embed(
        cls,
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
        password: str | None = None,
    ) -> Path:
        """Embed a payload, optionally encrypting it before embedding."""

        carrier_path = Path(carrier_path)
        payload_path = Path(payload_path)
        output_path = Path(output_path)

        file_format = cls._detect_carrier_format(carrier_path)

        if not payload_path.exists() or not payload_path.is_file():
            raise FileNotFoundError(
                f"Payload file not found: {payload_path}"
            )

        if password is None:
            return cls._embed_with_plugin(
                file_format,
                carrier_path,
                payload_path,
                output_path,
            )

        # First create the ordinary versioned package containing the
        # original filename and payload. Then encrypt that whole package.
        original_package = PayloadCodec.encode(
            payload_path.name,
            payload_path.read_bytes(),
        )

        encrypted_envelope = PayloadCrypto.encrypt(
            original_package,
            password,
        )

        # The carrier-specific processor embeds this temporary encrypted
        # file using its normal format-specific embedding method.
        with tempfile.TemporaryDirectory(
            prefix="infosec-payload-"
        ) as temporary_directory:

            encrypted_path = (
                Path(temporary_directory)
                / PayloadCrypto.WRAPPED_FILENAME
            )

            encrypted_path.write_bytes(encrypted_envelope)

            return cls._embed_with_plugin(
                file_format,
                carrier_path,
                encrypted_path,
                output_path,
                placement_password=password,
            )

    @classmethod
    def extract(
        cls,
        carrier_path: Path,
        output_dir: Path,
        password: str | None = None,
    ) -> Path:
        """Extract a payload and decrypt it when it is password-protected."""

        carrier_path = Path(carrier_path)
        output_dir = Path(output_dir)

        file_format = cls._detect_carrier_format(carrier_path)

        # Always extract to a temporary directory first. This prevents an
        # encrypted intermediate file from being mistaken for the final file.
        with tempfile.TemporaryDirectory(
            prefix="infosec-recovery-"
        ) as temporary_directory:

            temporary_output = Path(temporary_directory)

            extracted_path = cls._extract_with_plugin(
                file_format,
                carrier_path,
                temporary_output,
                placement_password=password,
            )

            if not extracted_path.exists() or not extracted_path.is_file():
                raise ValueError(
                    "Carrier processor did not produce a recovered file."
                )

            extracted_bytes = extracted_path.read_bytes()

            is_encrypted_wrapper = (
                extracted_path.name == PayloadCrypto.WRAPPED_FILENAME
                and PayloadCrypto.is_envelope(extracted_bytes)
            )

            if is_encrypted_wrapper:
                if password is None:
                    raise PasswordRequiredError(
                        "This carrier contains a password-protected payload."
                    )

                decrypted_package = PayloadCrypto.decrypt(
                    extracted_bytes,
                    password,
                )

                recovered = PayloadCodec.decode(
                    decrypted_package
                )

                return cls._write_recovered_file(
                    recovered["filename"],
                    recovered["payload"],
                    output_dir,
                )

            # Backward compatibility: ordinary unencrypted packages
            # continue to extract without asking for a password.
            return cls._write_recovered_file(
                extracted_path.name,
                extracted_bytes,
                output_dir,
            )
