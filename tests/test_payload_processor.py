import pytest

from infosec_toolkit.core.payload_processor import PayloadProcessor


def test_dispatcher_rejects_unknown_binary_carrier(tmp_path):
    carrier = tmp_path / "video.mp4"
    carrier.write_bytes(b"\xff\x00\xfe\x01")

    with pytest.raises(
        ValueError,
        match="Unsupported or unrecognized",
    ):
        PayloadProcessor.extract(
            carrier,
            tmp_path / "out",
        )


def test_dispatcher_rejects_content_extension_mismatch(tmp_path):
    carrier = tmp_path / "misnamed.mp4"

    carrier.write_text(
        "this is plain text",
        encoding="utf-8",
    )

    with pytest.raises(
        ValueError,
        match="identified as TXT",
    ):
        PayloadProcessor.extract(
            carrier,
            tmp_path / "out",
        )