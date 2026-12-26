
from __future__ import annotations

import struct
import zlib
import unicodedata
from typing import Any


class PayloadCodec:
    """Create and validate the legacy, unencrypted payload package."""

    MAGIC = b"IFSPAYLD"
    VERSION = 1

    HEADER = struct.Struct(">8sBHQI")

    MAX_FILENAME_BYTES = 255
    # This is the limit for the actual recovered payload. The outer package
    # can be slightly larger when it contains the encrypted envelope wrapper.
    MAX_PAYLOAD_SIZE = 100 * 1024 * 1024
    MAX_ENCODED_PAYLOAD_SIZE = MAX_PAYLOAD_SIZE + 4096
    ENCRYPTED_WRAPPER_FILENAME = "__infosec_encrypted_payload__.ifspenc"

    @classmethod
    def _validate_filename(cls, filename: str) -> bytes:
        if not isinstance(filename, str):
            raise TypeError("Filename must be a string.")

        if filename in {"", ".", ".."}:
            raise ValueError("Filename cannot be empty or a path marker.")

        forbidden_characters = (
            "/", "\\", "\x00", ":", "*", "?", '"', "<", ">", "|"
        )
        if any(character in filename for character in forbidden_characters):
            raise ValueError("Filename must be a simple name, not a path or unsafe name.")
        if filename.endswith((".", " ")):
            raise ValueError("Filename must not end with a dot or space.")
        if any(unicodedata.category(character) in {"Cc", "Cf", "Cs"} for character in filename):
            raise ValueError("Filename must not contain control or invisible formatting characters.")

        # Reject Windows device names on every operating system so a carrier
        # extracted on Windows cannot target a reserved device path.
        device_stem = filename.split(".", 1)[0].rstrip(" .").casefold()
        reserved_names = {"con", "prn", "aux", "nul"}
        reserved_names.update(f"com{index}" for index in range(1, 10))
        reserved_names.update(f"lpt{index}" for index in range(1, 10))
        if device_stem in reserved_names:
            raise ValueError("Filename uses a reserved Windows device name.")

        try:
            encoded_name = filename.encode("utf-8")
        except UnicodeEncodeError as error:
            raise ValueError("Filename is not valid UTF-8.") from error

        if not encoded_name:
            raise ValueError("Filename cannot be empty.")

        if len(encoded_name) > cls.MAX_FILENAME_BYTES:
            raise ValueError(
                f"Filename exceeds {cls.MAX_FILENAME_BYTES} UTF-8 bytes."
            )

        return encoded_name

    @classmethod
    def _validate_payload_size(cls, payload_size: int) -> None:
        if isinstance(payload_size, bool) or not isinstance(payload_size, int):
            raise TypeError("Payload size must be an integer.")

        if payload_size < 0:
            raise ValueError("Payload size cannot be negative.")

        if payload_size > cls.MAX_PAYLOAD_SIZE:
            raise ValueError(
                f"Payload exceeds the {cls.MAX_PAYLOAD_SIZE} byte limit."
            )

    @classmethod
    def validate_package_payload_size(cls, filename: str, payload_size: int) -> None:
        """Validate the bytes stored after a package filename.

        The encrypted wrapper is larger than the original payload because it
        contains an authenticated envelope header, salt, nonce and GCM tag.
        Keep the original file-size limit while reserving a small bounded
        allowance for that wrapper metadata.
        """
        if filename == cls.ENCRYPTED_WRAPPER_FILENAME:
            if isinstance(payload_size, bool) or not isinstance(payload_size, int):
                raise TypeError("Payload size must be an integer.")
            if payload_size < 0:
                raise ValueError("Payload size cannot be negative.")
            if payload_size > cls.MAX_ENCODED_PAYLOAD_SIZE:
                raise ValueError("Encrypted wrapper exceeds the package envelope size limit.")
            return
        cls._validate_payload_size(payload_size)

    @classmethod
    def required_size(
        cls,
        filename: str,
        payload_size: int,
    ) -> int:
        encoded_name = cls._validate_filename(filename)
        cls.validate_package_payload_size(filename, payload_size)

        return cls.HEADER.size + len(encoded_name) + payload_size

    @classmethod
    def check_capacity(
        cls,
        filename: str,
        payload_size: int,
        available_capacity: int,
    ) -> dict[str, Any]:
        if (
            isinstance(available_capacity, bool)
            or not isinstance(available_capacity, int)
        ):
            raise TypeError("Available capacity must be an integer.")

        if available_capacity < 0:
            raise ValueError("Available capacity cannot be negative.")

        required = cls.required_size(filename, payload_size)

        return {
            "fits": required <= available_capacity,
            "required_bytes": required,
            "available_capacity_bytes": available_capacity,
            "remaining_bytes": max(0, available_capacity - required),
        }

    @classmethod
    def inspect_header(cls, header: bytes) -> dict[str, int]:
        """Inspect a legacy package header without reading its entire body."""

        if len(header) != cls.HEADER.size:
            raise ValueError("Payload package header is incomplete.")

        (
            magic,
            version,
            filename_size,
            payload_size,
            _checksum,
        ) = cls.HEADER.unpack(header)

        if magic != cls.MAGIC:
            raise ValueError("Package identifier is invalid.")

        if version != cls.VERSION:
            raise ValueError(
                f"Unsupported package version: {version}."
            )

        if filename_size == 0 or filename_size > cls.MAX_FILENAME_BYTES:
            raise ValueError("Package contains an invalid filename length.")

        if payload_size > cls.MAX_ENCODED_PAYLOAD_SIZE:
            raise ValueError("Payload package exceeds the encoded size limit.")

        package_size = (
            cls.HEADER.size + filename_size + payload_size
        )

        return {
            "filename_size": filename_size,
            "payload_size": payload_size,
            "package_size": package_size,
        }

    @classmethod
    def encode(
        cls,
        filename: str,
        payload: bytes,
    ) -> bytes:
        encoded_name = cls._validate_filename(filename)

        if not isinstance(payload, (bytes, bytearray, memoryview)):
            raise TypeError("Payload must be bytes-like data.")

        payload_bytes = bytes(payload)
        payload_size = len(payload_bytes)

        cls.validate_package_payload_size(filename, payload_size)

        checksum = zlib.crc32(payload_bytes) & 0xFFFFFFFF

        header = cls.HEADER.pack(
            cls.MAGIC,
            cls.VERSION,
            len(encoded_name),
            payload_size,
            checksum,
        )

        return header + encoded_name + payload_bytes

    @classmethod
    def decode(cls, package: bytes) -> dict[str, Any]:
        if not isinstance(package, (bytes, bytearray, memoryview)):
            raise TypeError("Package must be bytes-like data.")

        package_bytes = bytes(package)

        if len(package_bytes) < cls.HEADER.size:
            raise ValueError("Package is shorter than its fixed header.")

        header_info = cls.inspect_header(
            package_bytes[:cls.HEADER.size]
        )

        expected_size = header_info["package_size"]

        if len(package_bytes) < expected_size:
            raise ValueError("Package is incomplete or truncated.")

        if len(package_bytes) > expected_size:
            raise ValueError("Package contains unexpected trailing bytes.")

        filename_start = cls.HEADER.size
        filename_end = filename_start + header_info["filename_size"]

        filename_bytes = package_bytes[filename_start:filename_end]

        try:
            filename = filename_bytes.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ValueError(
                "Package filename is not valid UTF-8."
            ) from error

        cls._validate_filename(filename)
        cls.validate_package_payload_size(filename, header_info["payload_size"])

        payload = package_bytes[filename_end:]

        if len(payload) != header_info["payload_size"]:
            raise ValueError("Payload length does not match the header.")

        (
            _magic,
            _version,
            _filename_size,
            _payload_size,
            stored_checksum,
        ) = cls.HEADER.unpack_from(package_bytes)

        actual_checksum = zlib.crc32(payload) & 0xFFFFFFFF

        if actual_checksum != stored_checksum:
            raise ValueError(
                "Payload checksum mismatch. The payload may be corrupted."
            )

        return {
            "filename": filename,
            "payload": payload,
            "payload_size_bytes": len(payload),
            "crc32": f"{actual_checksum:08x}",
            "integrity_valid": True,
        }
