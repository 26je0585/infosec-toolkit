import numpy as np
import pytest

from PIL import Image

from infosec_toolkit.core.image_payload import ImagePayloadProcessor
from infosec_toolkit.core.payload_codec import PayloadCodec
from infosec_toolkit.plugins.image.plugin import ImagePlugin


@pytest.mark.parametrize(
    ("extension", "image_format"),
    [
        ("png", "PNG"),
        ("bmp", "BMP"),
    ],
)
def test_payload_round_trip_for_png_and_bmp(
    tmp_path,
    extension,
    image_format,
):
    carrier = tmp_path / f"carrier.{extension}"
    payload = tmp_path / "notes.txt"
    embedded = tmp_path / f"embedded.{extension}"
    extract_dir = tmp_path / "recovered"

    original_payload = (
        b"A local test payload for image round-trip validation."
    )

    Image.new(
        "RGB",
        (40, 40),
        (80, 120, 160),
    ).save(carrier, format=image_format)

    payload.write_bytes(original_payload)

    result = ImagePayloadProcessor.embed(
        carrier,
        payload,
        embedded,
    )

    recovered = ImagePayloadProcessor.extract(
        result,
        extract_dir,
    )

    assert result == embedded
    assert recovered.name == "notes.txt"
    assert recovered.read_bytes() == original_payload


def test_png_alpha_channel_is_preserved(tmp_path):
    carrier = tmp_path / "alpha.png"
    payload = tmp_path / "message.txt"
    embedded = tmp_path / "alpha_embedded.png"
    recovered_dir = tmp_path / "recovered"

    Image.new(
        "RGBA",
        (40, 40),
        (20, 40, 60, 123),
    ).save(carrier)

    with Image.open(carrier) as original:
        original_alpha = np.asarray(
            original.getchannel("A")
        ).copy()

    payload.write_bytes(b"alpha remains unchanged")

    ImagePayloadProcessor.embed(
        carrier,
        payload,
        embedded,
    )

    with Image.open(embedded) as result:
        embedded_alpha = np.asarray(
            result.getchannel("A")
        ).copy()

    assert np.array_equal(
        embedded_alpha,
        original_alpha,
    )

    recovered = ImagePayloadProcessor.extract(
        embedded,
        recovered_dir,
    )

    assert recovered.read_bytes() == payload.read_bytes()


def test_original_carrier_is_not_modified(tmp_path):
    carrier = tmp_path / "carrier.png"
    payload = tmp_path / "payload.txt"
    output = tmp_path / "output.png"

    Image.new(
        "RGB",
        (40, 40),
        (12, 34, 56),
    ).save(carrier)

    payload.write_bytes(b"do not modify original")

    original_bytes = carrier.read_bytes()

    ImagePayloadProcessor.embed(
        carrier,
        payload,
        output,
    )

    assert carrier.read_bytes() == original_bytes
    assert output.exists()


def test_rejects_insufficient_image_capacity(tmp_path):
    carrier = tmp_path / "tiny.png"
    payload = tmp_path / "payload.txt"
    output = tmp_path / "tiny_embedded.png"

    Image.new(
        "RGB",
        (5, 5),
        (1, 2, 3),
    ).save(carrier)

    payload.write_bytes(b"this package cannot fit")

    with pytest.raises(
        ValueError,
        match="Insufficient image capacity",
    ):
        ImagePayloadProcessor.embed(
            carrier,
            payload,
            output,
        )

    assert not output.exists()


def test_refuses_to_overwrite_existing_output(tmp_path):
    carrier = tmp_path / "carrier.png"
    payload = tmp_path / "payload.txt"
    output = tmp_path / "existing.png"

    Image.new(
        "RGB",
        (40, 40),
        (1, 2, 3),
    ).save(carrier)

    payload.write_bytes(b"payload")
    output.write_bytes(b"keep this file")

    with pytest.raises(FileExistsError):
        ImagePayloadProcessor.embed(
            carrier,
            payload,
            output,
        )

    assert output.read_bytes() == b"keep this file"


def test_rejects_output_extension_that_does_not_match_carrier(tmp_path):
    carrier = tmp_path / "carrier.png"
    payload = tmp_path / "payload.txt"
    output = tmp_path / "embedded.bmp"

    Image.new(
        "RGB",
        (40, 40),
        (1, 2, 3),
    ).save(carrier)

    payload.write_bytes(b"payload")

    with pytest.raises(ValueError, match="extension"):
        ImagePayloadProcessor.embed(
            carrier,
            payload,
            output,
        )


def test_rejects_image_without_payload_package(tmp_path):
    carrier = tmp_path / "ordinary.png"
    output_dir = tmp_path / "recovered"

    Image.new(
        "RGB",
        (40, 40),
        (255, 255, 255),
    ).save(carrier)

    with pytest.raises(
        ValueError,
        match="No supported payload package",
    ):
        ImagePayloadProcessor.extract(
            carrier,
            output_dir,
        )


def test_rejects_missing_payload_file(tmp_path):
    carrier = tmp_path / "carrier.png"
    output = tmp_path / "embedded.png"

    Image.new(
        "RGB",
        (40, 40),
        (1, 2, 3),
    ).save(carrier)

    with pytest.raises(
        FileNotFoundError,
        match="Payload file not found",
    ):
        ImagePayloadProcessor.embed(
            carrier,
            tmp_path / "missing.txt",
            output,
        )


def test_image_plugin_embed_and_extract_methods(tmp_path):
    carrier = tmp_path / "carrier.png"
    payload = tmp_path / "plugin_payload.txt"
    embedded = tmp_path / "plugin_embedded.png"
    output_dir = tmp_path / "plugin_recovered"

    Image.new(
        "RGB",
        (40, 40),
        (20, 30, 40),
    ).save(carrier)

    payload.write_bytes(b"plugin API round trip")

    plugin = ImagePlugin()

    plugin.embed(
        carrier,
        payload,
        embedded,
    )

    recovered = plugin.extract(
        embedded,
        output_dir,
    )

    assert recovered.read_bytes() == payload.read_bytes()


def test_plugin_password_argument_encrypts_and_recovers_payload(tmp_path):
    carrier = tmp_path / "carrier.png"
    payload = tmp_path / "payload.txt"
    output = tmp_path / "embedded.png"
    recovered_dir = tmp_path / "recovered"

    Image.new("RGB", (128, 128), (20, 30, 40)).save(carrier)
    payload.write_bytes(b"password protected plugin API")

    plugin = ImagePlugin()
    plugin.embed(carrier, payload, output, password="a-long-test-password")
    recovered = plugin.extract(output, recovered_dir, password="a-long-test-password")

    assert recovered.read_bytes() == payload.read_bytes()


def test_rejects_payload_larger_than_configured_limit(
    tmp_path,
    monkeypatch,
):
    carrier = tmp_path / "carrier.png"
    payload = tmp_path / "payload.txt"
    output = tmp_path / "embedded.png"

    Image.new(
        "RGB",
        (40, 40),
        (1, 2, 3),
    ).save(carrier)

    payload.write_bytes(b"12345")

    monkeypatch.setattr(
        PayloadCodec,
        "MAX_PAYLOAD_SIZE",
        4,
    )

    with pytest.raises(
        ValueError,
        match="exceeds the 4 byte limit",
    ):
        ImagePayloadProcessor.embed(
            carrier,
            payload,
            output,
        )


def test_detects_corrupted_embedded_payload(tmp_path):
    carrier = tmp_path / "carrier.png"
    payload = tmp_path / "payload.bin"
    embedded = tmp_path / "embedded.png"
    corrupted = tmp_path / "corrupted.png"
    output_dir = tmp_path / "recovered"

    Image.new(
        "RGB",
        (40, 40),
        (50, 80, 110),
    ).save(carrier)

    payload.write_bytes(b"checksum must detect this change")

    ImagePayloadProcessor.embed(
        carrier,
        payload,
        embedded,
    )

    with Image.open(embedded) as image:
        pixels = np.asarray(
            image.convert("RGB")
        ).copy()

    rgb_values = pixels.reshape(-1)

    payload_bit_offset = (
        PayloadCodec.HEADER.size
        + len(payload.name.encode("utf-8"))
    ) * 8

    # Change one bit in the stored payload for the corruption test.
    rgb_values[payload_bit_offset] ^= 1

    Image.fromarray(pixels).save(corrupted)

    with pytest.raises(
        ValueError,
        match="checksum mismatch",
    ):
        ImagePayloadProcessor.extract(
            corrupted,
            output_dir,
        )

    assert not output_dir.exists()

def test_png_text_metadata_is_preserved_during_embedding(tmp_path):
    from PIL.PngImagePlugin import PngInfo
    carrier = tmp_path / "metadata.png"
    payload = tmp_path / "payload.txt"
    output = tmp_path / "metadata-embedded.png"
    metadata = PngInfo()
    metadata.add_text("Description", "retain this metadata")
    Image.new("RGB", (64, 64), (25, 50, 75)).save(carrier, pnginfo=metadata)
    payload.write_text("small payload", encoding="utf-8")
    ImagePayloadProcessor.embed(carrier, payload, output)
    with Image.open(output) as embedded:
        assert embedded.info.get("Description") == "retain this metadata"


def test_apng_and_16_bit_png_are_rejected_for_embedding(tmp_path):
    # A two-frame APNG is intentionally not rewritten as a single still frame.
    first = Image.new("RGB", (32, 32), "red")
    second = Image.new("RGB", (32, 32), "blue")
    apng = tmp_path / "animated.png"
    first.save(apng, save_all=True, append_images=[second], duration=100, loop=0)
    payload = tmp_path / "payload.txt"
    payload.write_text("payload", encoding="utf-8")
    with pytest.raises(ValueError, match="(?i)multi-frame|16-bit"):
        ImagePayloadProcessor.embed(apng, payload, tmp_path / "animated-out.png")

    sixteen = tmp_path / "sixteen.png"
    Image.fromarray(np.zeros((32, 32), dtype=np.uint16)).save(sixteen)
    with pytest.raises(ValueError, match="16-bit"):
        ImagePayloadProcessor.embed(sixteen, payload, tmp_path / "sixteen-out.png")


def test_jpg_alias_reaches_analysis_only_plugin_and_refuses_embedding(tmp_path):
    from infosec_toolkit.core.payload_processor import PayloadProcessor
    carrier = tmp_path / "photo.jpg"
    payload = tmp_path / "payload.txt"
    Image.new("RGB", (16, 16), "green").save(carrier, format="JPEG")
    payload.write_text("payload", encoding="utf-8")
    with pytest.raises(ValueError, match="PNG and BMP only"):
        PayloadProcessor.embed(carrier, payload, tmp_path / "out.jpg")
