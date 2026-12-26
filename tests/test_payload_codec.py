import struct

import pytest

from infosec_toolkit.core.payload_codec import PayloadCodec


def test_payload_round_trip():
    original_payload = b"Sample payload for local integrity testing."

    package = PayloadCodec.encode(
        "sample.txt",
        original_payload,
    )

    restored = PayloadCodec.decode(package)

    assert restored["filename"] == "sample.txt"
    assert restored["payload"] == original_payload
    assert restored["payload_size_bytes"] == len(original_payload)
    assert restored["integrity_valid"] is True
    assert len(restored["crc32"]) == 8


def test_capacity_exact_fit():
    required = PayloadCodec.required_size(
        "sample.txt",
        100,
    )

    result = PayloadCodec.check_capacity(
        "sample.txt",
        100,
        required,
    )

    assert result["fits"] is True
    assert result["required_bytes"] == required
    assert result["remaining_bytes"] == 0


def test_capacity_reports_insufficient_space():
    required = PayloadCodec.required_size(
        "sample.txt",
        100,
    )

    result = PayloadCodec.check_capacity(
        "sample.txt",
        100,
        required - 1,
    )

    assert result["fits"] is False
    assert result["remaining_bytes"] == 0


@pytest.mark.parametrize(
    "filename",
    [
        "",
        ".",
        "..",
        "folder/file.txt",
        r"folder\file.txt",
    ],
)
def test_rejects_invalid_filename(filename):
    with pytest.raises(ValueError):
        PayloadCodec.encode(filename, b"sample")


def test_rejects_wrong_package_identifier():
    package = bytearray(
        PayloadCodec.encode("sample.txt", b"hello")
    )

    package[:8] = b"BADMAGIC"

    with pytest.raises(ValueError, match="identifier"):
        PayloadCodec.decode(package)


def test_rejects_unsupported_version():
    package = bytearray(
        PayloadCodec.encode("sample.txt", b"hello")
    )

    # Byte 8 stores the package version.
    package[8] = 99

    with pytest.raises(ValueError, match="version"):
        PayloadCodec.decode(package)


def test_rejects_truncated_package():
    package = PayloadCodec.encode(
        "sample.txt",
        b"hello",
    )

    with pytest.raises(ValueError, match="truncated"):
        PayloadCodec.decode(package[:-1])


def test_rejects_unexpected_trailing_bytes():
    package = PayloadCodec.encode(
        "sample.txt",
        b"hello",
    )

    with pytest.raises(ValueError, match="trailing"):
        PayloadCodec.decode(package + b"EXTRA")


def test_rejects_payload_checksum_mismatch():
    package = bytearray(
        PayloadCodec.encode(
            "sample.txt",
            b"original payload",
        )
    )

    # Change one byte in the stored payload.
    package[-1] ^= 1

    with pytest.raises(ValueError, match="checksum"):
        PayloadCodec.decode(package)


def test_rejects_payload_length_over_limit():
    package = bytearray(
        PayloadCodec.encode("sample.txt", b"x")
    )

    # Header layout:
    # 8 bytes magic + 1 byte version + 2 bytes filename length.
    payload_length_offset = 11

    struct.pack_into(
        ">Q",
        package,
        payload_length_offset,
        PayloadCodec.MAX_PAYLOAD_SIZE + 1,
    )

    # The filename is stored immediately after the fixed header, so the
    # decoder first verifies that the declared body is present. A complete
    # package is then checked against the filename-specific payload limit.
    with pytest.raises(ValueError, match="truncated"):
        PayloadCodec.decode(package)


def test_filename_specific_size_limits_allow_encrypted_wrapper_only():
    PayloadCodec.validate_package_payload_size(
        PayloadCodec.ENCRYPTED_WRAPPER_FILENAME,
        PayloadCodec.MAX_PAYLOAD_SIZE + 2048,
    )

    with pytest.raises(ValueError, match="limit"):
        PayloadCodec.validate_package_payload_size(
            "ordinary.txt",
            PayloadCodec.MAX_PAYLOAD_SIZE + 1,
        )

@pytest.mark.parametrize(
    "filename",
    [
        "CON", "CON.txt", "PRN", "AUX.log", "NUL", "COM1.txt", "COM9",
        "LPT1", "LPT9.csv", "CON .txt", "con...txt",
        "bad\nname.txt", "bad\x1fname.txt", "bi\u202ede.txt",
        "trailing.", "trailing ",
    ],
)
def test_rejects_windows_reserved_names_control_characters_and_trailing_dot_space(filename):
    with pytest.raises(ValueError):
        PayloadCodec.encode(filename, b"sample")
