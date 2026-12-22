
import pytest

from infosec_toolkit.core.payload_codec import PayloadCodec
from infosec_toolkit.core.payload_crypto import PayloadCrypto


PASSWORD = "correct-horse-battery"


def test_encrypt_and_decrypt_package():
    original = PayloadCodec.encode(
        "secret.txt",
        b"My original payload content",
    )

    encrypted = PayloadCrypto.encrypt(original, PASSWORD)

    assert encrypted.startswith(PayloadCrypto.MAGIC)
    assert encrypted != original

    decrypted = PayloadCrypto.decrypt(encrypted, PASSWORD)

    assert decrypted == original

    recovered = PayloadCodec.decode(decrypted)

    assert recovered["filename"] == "secret.txt"
    assert recovered["payload"] == b"My original payload content"
    assert recovered["integrity_valid"] is True


def test_wrong_password_is_rejected():
    encrypted = PayloadCrypto.encrypt(b"sample data", PASSWORD)

    with pytest.raises(ValueError, match="incorrect or encrypted payload"):
        PayloadCrypto.decrypt(encrypted, "another-password")


def test_modified_ciphertext_is_rejected():
    encrypted = bytearray(
        PayloadCrypto.encrypt(b"important data", PASSWORD)
    )

    encrypted[-1] ^= 1

    with pytest.raises(ValueError, match="incorrect or encrypted payload"):
        PayloadCrypto.decrypt(bytes(encrypted), PASSWORD)


def test_encryption_uses_a_new_salt_and_nonce():
    first = PayloadCrypto.encrypt(b"same content", PASSWORD)
    second = PayloadCrypto.encrypt(b"same content", PASSWORD)

    salt_start = PayloadCrypto.HEADER.size
    salt_end = salt_start + PayloadCrypto.SALT_SIZE
    nonce_end = salt_end + PayloadCrypto.NONCE_SIZE

    assert first[salt_start:salt_end] != second[salt_start:salt_end]
    assert first[salt_end:nonce_end] != second[salt_end:nonce_end]


def test_password_must_have_at_least_eight_characters():
    with pytest.raises(ValueError, match="at least 8 characters"):
        PayloadCrypto.encrypt(b"sample", "short")


def test_permutation_maps_every_index_exactly_once():
    key = b"k" * 32
    count = 127

    positions = {
        PayloadCrypto.permuted_index(index, count, key)
        for index in range(count)
    }

    assert len(positions) == count
    assert positions == set(range(count))


def test_permutation_is_reproducible_with_the_same_key():
    key = b"z" * 32
    count = 100

    first = [
        PayloadCrypto.permuted_index(index, count, key)
        for index in range(count)
    ]

    second = [
        PayloadCrypto.permuted_index(index, count, key)
        for index in range(count)
    ]

    assert first == second
