from pathlib import Path

import pytest

from infosec_toolkit.core.payload_processor import PayloadProcessor


def test_dispatcher_rejects_unknown_binary_carrier(tmp_path: Path) -> None:
    carrier = tmp_path / "video.mp4"
    carrier.write_bytes(b"\xff\x00\xfe\x01")

    with pytest.raises(ValueError, match="Unsupported or unrecognized"):
        PayloadProcessor.extract(carrier, tmp_path / "out")


def test_dispatcher_uses_content_for_renamed_text_carrier_roundtrip(tmp_path: Path) -> None:
    original_carrier = tmp_path / "carrier.txt"
    payload = tmp_path / "message.txt"
    embedded_carrier = tmp_path / "embedded.txt"
    renamed_carrier = tmp_path / "embedded.data"

    original_carrier.write_text("ordinary carrier text", encoding="utf-8")
    payload.write_text("content-based dispatch works", encoding="utf-8")
    PayloadProcessor.embed(original_carrier, payload, embedded_carrier)
    renamed_carrier.write_bytes(embedded_carrier.read_bytes())

    recovered = PayloadProcessor.extract(renamed_carrier, tmp_path / "recovered")

    assert recovered.read_bytes() == payload.read_bytes()
