import pytest

from infosec_toolkit.core.text_payload import TextPayloadProcessor


@pytest.mark.parametrize(
    ("encoding", "bom"),
    [
        ("utf-8", b""),
        ("utf-8", b"\xef\xbb\xbf"),
        ("utf-16-le", b"\xff\xfe"),
        ("utf-16-be", b"\xfe\xff"),
    ],
)
def test_txt_round_trip_and_preserve_encoding(
    tmp_path,
    encoding,
    bom,
):
    carrier = tmp_path / "carrier.txt"
    payload = tmp_path / "secret.bin"
    embedded = tmp_path / "embedded.txt"

    original_text = (
        "A normal text document. Unicode: café नमस्ते.\n"
    )

    carrier.write_bytes(
        bom + original_text.encode(encoding)
    )

    payload.write_bytes(bytes(range(32)))

    TextPayloadProcessor.embed(
        carrier,
        payload,
        embedded,
    )

    recovered = TextPayloadProcessor.extract(
        embedded,
        tmp_path / "recovered",
    )

    assert recovered.read_bytes() == payload.read_bytes()

    extracted_text, _ = TextPayloadProcessor._decode_carrier(
        embedded.read_bytes()
    )

    assert extracted_text.startswith(original_text)
    assert embedded.read_bytes().startswith(bom)

    assert carrier.read_bytes() == (
        bom + original_text.encode(encoding)
    )


def test_txt_rejects_carrier_without_payload(tmp_path):
    carrier = tmp_path / "plain.txt"

    carrier.write_text(
        "ordinary text",
        encoding="utf-8",
    )

    with pytest.raises(
        ValueError,
        match="No unique supported payload",
    ):
        TextPayloadProcessor.extract(
            carrier,
            tmp_path / "recovered",
        )


def test_txt_rejects_non_text_carrier(tmp_path):
    carrier = tmp_path / "invalid.txt"
    carrier.write_bytes(b"\xff\xfe\xff")

    with pytest.raises(
        ValueError,
        match="valid UTF-8",
    ):
        TextPayloadProcessor.extract(
            carrier,
            tmp_path / "recovered",
        )


def test_txt_refuses_existing_output(tmp_path):
    carrier = tmp_path / "carrier.txt"
    payload = tmp_path / "payload.txt"
    output = tmp_path / "out.txt"

    carrier.write_text(
        "base",
        encoding="utf-8",
    )

    payload.write_text(
        "data",
        encoding="utf-8",
    )

    output.write_text(
        "keep",
        encoding="utf-8",
    )

    with pytest.raises(FileExistsError):
        TextPayloadProcessor.embed(
            carrier,
            payload,
            output,
        )

    assert output.read_text(encoding="utf-8") == "keep"