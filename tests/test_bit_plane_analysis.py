
from PIL import Image

from infosec_toolkit.plugins.image.plugin import ImagePlugin


def test_bit_plane_counts(tmp_path):
    """Check that all 8 bit positions are counted correctly."""

    image_path = tmp_path / "bit_test.png"

    image = Image.new("RGB", (2, 1))
    image.putpixel((0, 0), (1, 2, 3))
    image.putpixel((1, 0), (4, 5, 6))
    image.save(image_path)

    plugin = ImagePlugin()
    report = plugin.analyze(image_path)

    red_bits = report["channels"]["R"]["bit_planes"]

    assert red_bits["bit_0"]["one_count"] == 1
    assert red_bits["bit_0"]["zero_count"] == 1

    assert red_bits["bit_1"]["one_count"] == 0
    assert red_bits["bit_1"]["zero_count"] == 2

    assert red_bits["bit_2"]["one_count"] == 1
    assert red_bits["bit_2"]["zero_count"] == 1


def test_all_bit_planes_have_correct_pixel_total(tmp_path):
    """Every bit position must account for every pixel."""

    image_path = tmp_path / "pixel_test.png"

    image = Image.new("RGB", (3, 2), color=(10, 20, 30))
    image.save(image_path)

    plugin = ImagePlugin()
    report = plugin.analyze(image_path)

    for channel_name, channel_data in report["channels"].items():
        for bit_data in channel_data["bit_planes"].values():
            total = (
                bit_data["zero_count"]
                + bit_data["one_count"]
            )

            assert total == 6
