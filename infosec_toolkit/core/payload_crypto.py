
from __future__ import annotations

import hashlib
import hmac
import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id


class PasswordRequiredError(ValueError):
    """Raised when an encrypted payload needs a password."""


class PayloadCrypto:
    """Encrypt payload packages using Argon2id and AES-256-GCM."""

    MAGIC = b"IFSPENC1"
    VERSION = 1

    # magic, version, ciphertext length, Argon2 memory, iterations,
    # lanes, reserved flags. This header is 23 bytes.
    HEADER = struct.Struct(">8sBIIIBB")

    SALT_SIZE = 16
    NONCE_SIZE = 12
    TAG_SIZE = 16

    MEMORY_COST_KIB = 64 * 1024
    ITERATIONS = 2
    LANES = 1

    BOOTSTRAP_SIZE = HEADER.size + SALT_SIZE + NONCE_SIZE

    MAX_PLAINTEXT_SIZE = 100 * 1024 * 1024 + 512

    WRAPPED_FILENAME = "__infosec_encrypted_payload__.ifspenc"

    @classmethod
    def validate_password(cls, password: str) -> None:
        if not isinstance(password, str):
            raise TypeError("Password must be a string.")

        if len(password) < 8:
            raise ValueError(
                "Password must contain at least 8 characters."
            )

        try:
            password.encode("utf-8")
        except UnicodeEncodeError as error:
            raise ValueError(
                "Password must be valid UTF-8 text."
            ) from error

    @classmethod
    def derive_key(
        cls,
        password: str,
        salt: bytes,
    ) -> bytes:
        """Derive a 256-bit key from the password and stored salt."""

        cls.validate_password(password)

        if not isinstance(salt, bytes) or len(salt) != cls.SALT_SIZE:
            raise ValueError("Invalid encryption salt.")

        kdf = Argon2id(
            salt=salt,
            length=32,
            iterations=cls.ITERATIONS,
            lanes=cls.LANES,
            memory_cost=cls.MEMORY_COST_KIB,
        )

        return kdf.derive(password.encode("utf-8"))

    @classmethod
    def encrypt(
        cls,
        plaintext: bytes,
        password: str,
    ) -> bytes:
        """Return a versioned encrypted envelope."""

        cls.validate_password(password)

        if not isinstance(plaintext, bytes):
            raise TypeError("Plaintext must be bytes.")

        if len(plaintext) > cls.MAX_PLAINTEXT_SIZE:
            raise ValueError("Payload exceeds the encryption size limit.")

        salt = os.urandom(cls.SALT_SIZE)
        nonce = os.urandom(cls.NONCE_SIZE)

        ciphertext_size = len(plaintext) + cls.TAG_SIZE

        header = cls.HEADER.pack(
            cls.MAGIC,
            cls.VERSION,
            ciphertext_size,
            cls.MEMORY_COST_KIB,
            cls.ITERATIONS,
            cls.LANES,
            0,
        )

        key = cls.derive_key(password, salt)

        # Authenticate the header, salt and nonce as well as the payload.
        associated_data = header + salt + nonce

        ciphertext = AESGCM(key).encrypt(
            nonce,
            plaintext,
            associated_data,
        )

        return associated_data + ciphertext

    @classmethod
    def inspect_header(cls, header: bytes) -> dict[str, int]:
        """Validate an encrypted envelope header without decrypting it."""

        if len(header) != cls.HEADER.size:
            raise ValueError("Encrypted payload header is incomplete.")

        (
            magic,
            version,
            ciphertext_size,
            memory_cost,
            iterations,
            lanes,
            reserved,
        ) = cls.HEADER.unpack(header)

        if magic != cls.MAGIC:
            raise ValueError("Encrypted payload identifier is invalid.")

        if version != cls.VERSION:
            raise ValueError(
                f"Unsupported encryption version: {version}."
            )

        # Do not trust arbitrary KDF costs supplied by a carrier.
        if (
            memory_cost != cls.MEMORY_COST_KIB
            or iterations != cls.ITERATIONS
            or lanes != cls.LANES
            or reserved != 0
        ):
            raise ValueError(
                "Encrypted payload contains unsupported security parameters."
            )

        if (
            ciphertext_size < cls.TAG_SIZE
            or ciphertext_size > cls.MAX_PLAINTEXT_SIZE + cls.TAG_SIZE
        ):
            raise ValueError("Encrypted payload length is invalid.")

        return {
            "ciphertext_size": ciphertext_size,
            "total_size": cls.BOOTSTRAP_SIZE + ciphertext_size,
        }

    @classmethod
    def inspect_envelope(cls, envelope: bytes) -> dict:
        """Validate the complete envelope and return its public metadata."""

        if len(envelope) < cls.BOOTSTRAP_SIZE:
            raise ValueError("Encrypted payload is incomplete.")

        header = envelope[:cls.HEADER.size]
        info = cls.inspect_header(header)

        if len(envelope) != info["total_size"]:
            raise ValueError(
                "Encrypted payload is truncated or contains trailing data."
            )

        salt_start = cls.HEADER.size
        salt_end = salt_start + cls.SALT_SIZE
        nonce_end = salt_end + cls.NONCE_SIZE

        return {
            **info,
            "salt": envelope[salt_start:salt_end],
            "nonce": envelope[salt_end:nonce_end],
        }

    @classmethod
    def is_envelope(cls, data: bytes) -> bool:
        return data.startswith(cls.MAGIC)

    @classmethod
    def decrypt(
        cls,
        envelope: bytes,
        password: str,
    ) -> bytes:
        """Authenticate and decrypt an encrypted envelope."""

        if not isinstance(envelope, bytes):
            raise TypeError("Encrypted envelope must be bytes.")

        if len(envelope) < cls.BOOTSTRAP_SIZE:
            raise ValueError("Encrypted payload is incomplete.")

        header = envelope[:cls.HEADER.size]
        info = cls.inspect_header(header)

        if len(envelope) != info["total_size"]:
            raise ValueError(
                "Encrypted payload is truncated or contains trailing data."
            )

        salt_start = cls.HEADER.size
        salt_end = salt_start + cls.SALT_SIZE
        nonce_end = salt_end + cls.NONCE_SIZE

        salt = envelope[salt_start:salt_end]
        nonce = envelope[salt_end:nonce_end]
        ciphertext = envelope[nonce_end:]

        key = cls.derive_key(password, salt)

        associated_data = envelope[:nonce_end]

        try:
            return AESGCM(key).decrypt(
                nonce,
                ciphertext,
                associated_data,
            )

        except InvalidTag:
            raise ValueError(
                "Password is incorrect or encrypted payload was modified."
            ) from None

    @staticmethod
    def _feistel_domain_permutation(
        value: int,
        bits: int,
        key: bytes,
    ) -> int:
        """Apply an HMAC-based Feistel permutation over a power-of-two domain."""

        half_bits = bits // 2
        mask = (1 << half_bits) - 1
        byte_width = (half_bits + 7) // 8

        left = value >> half_bits
        right = value & mask

        for round_number in range(8):
            message = (
                b"IFSP-POSITION-V1"
                + bytes([round_number])
                + right.to_bytes(byte_width, "big")
            )

            digest = hmac.new(
                key,
                message,
                hashlib.sha256,
            ).digest()

            function_value = (
                int.from_bytes(digest[:byte_width], "big") & mask
            )

            left, right = right, (left ^ function_value) & mask

        return (left << half_bits) | right

    @classmethod
    def permuted_index(
        cls,
        index: int,
        count: int,
        key: bytes,
    ) -> int:
        """Map an index to a unique pseudorandom index in [0, count).

        Cycle walking converts the power-of-two Feistel permutation into
        a permutation over the requested range without allocating a
        permutation array.
        """

        if count <= 0:
            raise ValueError("Permutation range must be positive.")

        if index < 0 or index >= count:
            raise ValueError("Permutation index is outside its range.")

        if len(key) != 32:
            raise ValueError("Position key must contain 32 bytes.")

        bits = max(2, (count - 1).bit_length())

        if bits % 2:
            bits += 1

        value = index

        while True:
            value = cls._feistel_domain_permutation(
                value,
                bits,
                key,
            )

            if value < count:
                return value
