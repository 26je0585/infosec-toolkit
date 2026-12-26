
from __future__ import annotations

import hashlib
import hmac
import os
import struct
from functools import lru_cache

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes


class PasswordRequiredError(ValueError):
    """Raised when an encrypted payload needs a password."""


class PayloadCrypto:
    """Encrypt payload packages using Argon2id and AES-256-GCM."""

    MAGIC = b"IFSPENC1"
    VERSION = 3  # Default for the existing video transport and public API.
    IMAGE_VERSION = 4  # Individual-channel CSPRNG placement for new image carriers.
    PREVIOUS_VERSION = 2
    LEGACY_VERSION = 1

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

    @staticmethod
    def derive_subkey(master_key: bytes, purpose: bytes) -> bytes:
        """Derive a version-2 purpose-specific key (kept for old carriers)."""
        if len(master_key) != 32:
            raise ValueError("Master key must contain 32 bytes.")
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"INFosec-Toolkit-v2/" + purpose,
        ).derive(master_key)

    @staticmethod
    def derive_v3_subkey(master_key: bytes, purpose: bytes) -> bytes:
        """Derive a version-3 key with a separate domain and purpose label."""
        if len(master_key) != 32:
            raise ValueError("Master key must contain 32 bytes.")
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"Infosec-Toolkit-v3/" + purpose,
        ).derive(master_key)

    @classmethod
    def derive_position_key(cls, password: str, salt: bytes, version: int) -> bytes:
        master_key = cls.derive_key(password, salt)
        if version == cls.LEGACY_VERSION:
            # Version 1 carriers used the Argon2id result directly.
            return master_key
        if version == cls.PREVIOUS_VERSION:
            return cls.derive_subkey(master_key, b"image-position")
        if version == cls.VERSION:
            return cls.derive_v3_subkey(master_key, b"aes-ctr-position-generator")
        if version == cls.IMAGE_VERSION:
            return cls.derive_v3_subkey(master_key, b"aes-ctr-individual-channel-position-v4")
        raise ValueError(f"Unsupported encryption version: {version}.")

    @classmethod
    def derive_encryption_key(cls, password: str, salt: bytes, version: int) -> bytes:
        master_key = cls.derive_key(password, salt)
        if version == cls.LEGACY_VERSION:
            return master_key
        if version == cls.PREVIOUS_VERSION:
            return cls.derive_subkey(master_key, b"aes-256-gcm")
        if version == cls.VERSION:
            return cls.derive_v3_subkey(master_key, b"aes-256-gcm")
        if version == cls.IMAGE_VERSION:
            return cls.derive_v3_subkey(master_key, b"aes-256-gcm-image-v4")
        raise ValueError(f"Unsupported encryption version: {version}.")

    @classmethod
    def encrypt(
        cls,
        plaintext: bytes,
        password: str,
        version: int | None = None,
    ) -> bytes:
        """Return a versioned encrypted envelope."""

        cls.validate_password(password)
        selected_version = cls.VERSION if version is None else version
        if selected_version not in {cls.LEGACY_VERSION, cls.PREVIOUS_VERSION, cls.VERSION, cls.IMAGE_VERSION}:
            raise ValueError(f"Unsupported encryption version: {selected_version}.")

        if not isinstance(plaintext, bytes):
            raise TypeError("Plaintext must be bytes.")

        if len(plaintext) > cls.MAX_PLAINTEXT_SIZE:
            raise ValueError("Payload exceeds the encryption size limit.")

        salt = os.urandom(cls.SALT_SIZE)
        nonce = os.urandom(cls.NONCE_SIZE)

        ciphertext_size = len(plaintext) + cls.TAG_SIZE

        header = cls.HEADER.pack(
            cls.MAGIC,
            selected_version,
            ciphertext_size,
            cls.MEMORY_COST_KIB,
            cls.ITERATIONS,
            cls.LANES,
            0,
        )

        key = cls.derive_encryption_key(password, salt, selected_version)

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

        if version not in {cls.LEGACY_VERSION, cls.PREVIOUS_VERSION, cls.VERSION, cls.IMAGE_VERSION}:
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
            "version": version,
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

        key = cls.derive_encryption_key(password, salt, info["version"])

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

    class _AESCTRStream:
        """Deterministic AES-CTR random stream with unbiased bounded draws."""

        def __init__(self, key: bytes) -> None:
            if len(key) != 32:
                raise ValueError("CSPRNG key must contain 32 bytes.")
            self._encryptor = Cipher(
                algorithms.AES(key),
                modes.CTR(b"\x00" * 16),
            ).encryptor()
            self._buffer = bytearray()

        def _read(self, size: int) -> bytes:
            while len(self._buffer) < size:
                request_size = max(4096, size - len(self._buffer))
                self._buffer.extend(self._encryptor.update(b"\x00" * request_size))
            result = bytes(self._buffer[:size])
            del self._buffer[:size]
            return result

        def randbelow(self, upper_bound: int) -> int:
            """Return a uniform integer in [0, upper_bound) by rejection sampling."""
            if upper_bound <= 0:
                raise ValueError("Random upper bound must be positive.")
            bit_count = upper_bound.bit_length()
            byte_count = (bit_count + 7) // 8
            mask = (1 << bit_count) - 1
            while True:
                candidate = int.from_bytes(self._read(byte_count), "big") & mask
                if candidate < upper_bound:
                    return candidate

    @classmethod
    def csprng_permuted_indices(
        cls,
        item_count: int,
        domain_size: int,
        key: bytes,
    ):
        """Choose unique positions with deterministic AES-CTR CSPRNG sampling.

        A sparse partial Fisher-Yates shuffle is used instead of materializing
        ``range(domain_size)`` as a NumPy array. It preserves the same sequence
        as the original dense implementation while reducing memory from O(N)
        to O(k), where k is the number of requested positions.
        """
        import numpy as np

        if item_count < 0 or domain_size <= 0 or item_count > domain_size:
            raise ValueError("CSPRNG permutation item and domain sizes are invalid.")
        if len(key) != 32:
            raise ValueError("CSPRNG position key must contain 32 bytes.")
        if item_count == 0:
            return np.empty(0, dtype=np.int64)

        stream = cls._AESCTRStream(key)
        swaps: dict[int, int] = {}
        positions = np.empty(item_count, dtype=np.int64)
        for index in range(item_count):
            selected = index + stream.randbelow(domain_size - index)
            chosen_value = swaps.get(selected, selected)
            if selected != index:
                swaps[selected] = swaps.get(index, index)
            swaps.pop(index, None)
            positions[index] = chosen_value
        return positions

    @classmethod
    def csprng_sample_channel_positions(
        cls,
        bit_count: int,
        available_channel_count: int,
        key: bytes,
    ):
        """Sample unique individual channel positions, not 8-channel blocks."""
        return cls.csprng_permuted_indices(bit_count, available_channel_count, key)

    @classmethod
    def position_indices(
        cls,
        item_count: int,
        domain_size: int,
        key: bytes,
        version: int,
    ):
        """Regenerate positions using the correct versioned algorithm."""
        if version in {cls.VERSION, cls.IMAGE_VERSION}:
            return cls.csprng_permuted_indices(item_count, domain_size, key)
        if version in {cls.LEGACY_VERSION, cls.PREVIOUS_VERSION}:
            return cls.permuted_indices(item_count, domain_size, key)
        raise ValueError(f"Unsupported encrypted placement version: {version}.")

    @staticmethod
    @lru_cache(maxsize=8)
    def _feistel_round_tables(bits: int, key: bytes) -> tuple[tuple[int, ...], ...]:
        """Precompute the small keyed round functions for repeated byte lookups."""
        half_bits = bits // 2
        mask = (1 << half_bits) - 1
        byte_width = (half_bits + 7) // 8
        table_size = 1 << half_bits
        tables: list[tuple[int, ...]] = []
        for round_number in range(8):
            values = []
            for right in range(table_size):
                message = (
                    b"IFSP-POSITION-V1"
                    + bytes([round_number])
                    + right.to_bytes(byte_width, "big")
                )
                digest = hmac.new(key, message, hashlib.sha256).digest()
                values.append(int.from_bytes(digest[:byte_width], "big") & mask)
            tables.append(tuple(values))
        return tuple(tables)

    @classmethod
    def _feistel_domain_permutation(
        cls, value: int, bits: int, key: bytes
    ) -> int:
        """Apply the original HMAC Feistel permutation using cached round tables."""
        half_bits = bits // 2
        mask = (1 << half_bits) - 1
        tables = cls._feistel_round_tables(bits, key)
        left = value >> half_bits
        right = value & mask
        for table in tables:
            left, right = right, (left ^ table[right]) & mask
        return (left << half_bits) | right

    @classmethod
    def permuted_indices(
        cls,
        item_count: int,
        domain_size: int,
        key: bytes,
        start: int = 0,
        stop: int | None = None,
    ):
        """Vectorized cycle-walked positions for a prefix of a larger domain."""
        import numpy as np

        if item_count <= 0 or domain_size <= 0 or item_count > domain_size:
            raise ValueError("Permutation item and domain sizes are invalid.")
        if len(key) != 32:
            raise ValueError("Position key must contain 32 bytes.")
        end = item_count if stop is None else stop
        if start < 0 or end < start or end > item_count:
            raise ValueError("Permutation slice is outside its range.")
        bits = max(2, (domain_size - 1).bit_length())
        if bits % 2:
            bits += 1
        half_bits = bits // 2
        mask = (1 << half_bits) - 1
        tables = cls._feistel_round_tables(bits, key)
        table_arrays = [np.asarray(table, dtype=np.uint32) for table in tables]

        def transform(values):
            left = values >> half_bits
            right = values & mask
            for table in table_arrays:
                left, right = right, (left ^ table[right]).astype(np.uint64) & mask
            return (left << half_bits) | right

        values = np.arange(start, end, dtype=np.uint64)
        mapped = transform(values)
        while np.any(mapped >= domain_size):
            outside = mapped >= domain_size
            mapped[outside] = transform(mapped[outside])
        return mapped.astype(np.int64)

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
