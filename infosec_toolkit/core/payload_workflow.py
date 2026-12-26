from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

from .payload_codec import PayloadCodec
from .payload_crypto import PayloadCrypto, PasswordRequiredError
from .safe_io import exclusive_binary_file


def _write_recovered_file(filename: str, payload: bytes, output_dir: Path) -> Path:
    PayloadCodec._validate_filename(filename)
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    output_path = output_dir / filename
    with exclusive_binary_file(output_path) as stream:
        stream.write(payload)
    return output_path


def embed_with_processor(
    processor: Any,
    carrier_path: Path,
    payload_path: Path,
    output_path: Path,
    password: str | None = None,
    *,
    keyed_image_placement: bool = False,
    envelope_version: int | None = None,
) -> Path:
    """Use one shared encryption workflow for every carrier plugin."""
    carrier_path = Path(carrier_path)
    payload_path = Path(payload_path)
    output_path = Path(output_path)

    if not payload_path.exists() or not payload_path.is_file():
        raise FileNotFoundError(f"Payload file not found: {payload_path}")
    payload_size = payload_path.stat().st_size
    PayloadCodec._validate_payload_size(payload_size)

    if password is None:
        return processor.embed(carrier_path, payload_path, output_path)

    original_package = PayloadCodec.encode(
        payload_path.name,
        payload_path.read_bytes(),
    )
    encrypted_envelope = PayloadCrypto.encrypt(
        original_package,
        password,
        version=envelope_version,
    )

    with tempfile.TemporaryDirectory(prefix="infosec-embed-") as temporary:
        wrapped_path = Path(temporary) / PayloadCrypto.WRAPPED_FILENAME
        wrapped_path.write_bytes(encrypted_envelope)
        if keyed_image_placement:
            return processor.embed(
                carrier_path,
                wrapped_path,
                output_path,
                placement_password=password,
            )
        return processor.embed(carrier_path, wrapped_path, output_path)


def extract_with_processor(
    processor: Any,
    carrier_path: Path,
    output_dir: Path,
    password: str | None = None,
    *,
    keyed_image_placement: bool = False,
    require_encrypted: bool = False,
) -> Path:
    """Extract through a plugin, then decrypt and restore the original file."""
    carrier_path = Path(carrier_path)
    output_dir = Path(output_dir)

    with tempfile.TemporaryDirectory(prefix="infosec-extract-") as temporary:
        intermediate_dir = Path(temporary)
        if keyed_image_placement:
            extracted_path = processor.extract(
                carrier_path,
                intermediate_dir,
                placement_password=password,
            )
        else:
            extracted_path = processor.extract(carrier_path, intermediate_dir)

        if not isinstance(extracted_path, Path):
            extracted_path = Path(extracted_path)
        if not extracted_path.exists() or not extracted_path.is_file():
            raise ValueError("The carrier plugin did not return a recovered file.")

        extracted_bytes = extracted_path.read_bytes()
        encrypted_wrapper = (
            extracted_path.name == PayloadCrypto.WRAPPED_FILENAME
            and PayloadCrypto.is_envelope(extracted_bytes)
        )

        if encrypted_wrapper:
            if password is None:
                raise PasswordRequiredError(
                    "This carrier contains a password-protected payload."
                )
            plaintext_package = PayloadCrypto.decrypt(extracted_bytes, password)
            recovered = PayloadCodec.decode(plaintext_package)
            return _write_recovered_file(
                recovered["filename"],
                recovered["payload"],
                output_dir,
            )

        if require_encrypted:
            raise ValueError("An encrypted payload was required, but this carrier contains an unencrypted payload.")

        # Preserve compatibility with existing, unencrypted version-1 packages.
        recovered = PayloadCodec.decode(
            PayloadCodec.encode(extracted_path.name, extracted_bytes)
        )
        return _write_recovered_file(
            recovered["filename"],
            recovered["payload"],
            output_dir,
        )
