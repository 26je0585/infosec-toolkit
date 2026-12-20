import pytest

from PIL import Image

from infosec_toolkit.core.image_capacity import ImageCapacityAnalyzer
from infosec_toolkit.plugins.image.plugin import ImagePlugin


def test_png_capacity_calculates_rgb_lsb_bytes(tmp_path):
    path = tmp_path / "small.png"

    Image.new(
        "RGB",
        (10, 8),
        (10, 20, 30),
    ).save(path)

    result = ImageCapacityAnalyzer.analyze(path)

    assert result["carrier_format"] == "png"
    assert result["pixel_count"] == 80
    assert result["eligible_channels"] == ["R", "G", "B"]
    assert result["available_bits"] == 240
    assert result["available_bytes"] == 30
    assert result["unused_capacity_bits"] == 0
    assert result["can_fit_empty_payload_package"] is False
    assert (
        result["maximum_payload_bytes_for_example_filename"]
        is None
    )


def test_bmp_capacity_calculates_unused_bits(tmp_path):
    path = tmp_path / "small.bmp"

    Image.new(
        "RGB",
        (5, 5),
        (100, 120, 140),
    ).save(path)

    result = ImageCapacityAnalyzer.analyze(path)

    assert result["carrier_format"] == "bmp"
    assert result["available_bits"] == 75
    assert result["available_bytes"] == 9
    assert result["unused_capacity_bits"] == 3


def test_capacity_excludes_alpha_channel(tmp_path):
    path = tmp_path / "alpha.png"

    Image.new(
        "RGBA",
        (20, 10),
        (10, 20, 30, 40),
    ).save(path)

    result = ImageCapacityAnalyzer.analyze(path)

    assert result["available_bits"] == 600
    assert result["available_bytes"] == 75
    assert "A" not in result["eligible_channels"]


def test_capacity_accounts_for_payload_package_overhead(tmp_path):
    path = tmp_path / "large.png"

    Image.new(
        "RGB",
        (20, 10),
        (1, 2, 3),
    ).save(path)

    result = ImageCapacityAnalyzer.analyze(
        path,
        "payload.bin",
    )

    assert result["available_bytes"] == 75
    assert result["payload_package_overhead_bytes"] == 34
    assert result["can_fit_empty_payload_package"] is True

    assert (
        result["maximum_payload_bytes_for_example_filename"]
        == 41
    )


def test_capacity_changes_when_filename_is_longer():
    short_name = ImageCapacityAnalyzer.calculate(
        20,
        10,
        "png",
        "a.txt",
    )

    long_name = ImageCapacityAnalyzer.calculate(
        20,
        10,
        "png",
        "longer_name.txt",
    )

    assert (
        long_name["payload_package_overhead_bytes"]
        > short_name["payload_package_overhead_bytes"]
    )

    assert (
        long_name["maximum_payload_bytes_for_example_filename"]
        < short_name["maximum_payload_bytes_for_example_filename"]
    )


def test_rejects_unsupported_image_format(tmp_path):
    path = tmp_path / "photo.jpg"

    Image.new(
        "RGB",
        (20, 10),
        (1, 2, 3),
    ).save(path)

    with pytest.raises(ValueError, match="PNG and BMP"):
        ImageCapacityAnalyzer.analyze(path)


def test_rejects_invalid_image(tmp_path):
    path = tmp_path / "invalid.png"

    path.write_text(
        "not an image",
        encoding="utf-8",
    )

    with pytest.raises(
        ValueError,
        match="valid readable image",
    ):
        ImageCapacityAnalyzer.analyze(path)


def test_image_plugin_includes_capacity_report(tmp_path):
    path = tmp_path / "plugin.png"

    Image.new(
        "RGB",
        (10, 8),
        (10, 20, 30),
    ).save(path)

    result = ImagePlugin().analyze(path)

    assert result["format"] == "png"
    assert result["payload_capacity"]["available_bytes"] == 30

    assert result["payload_capacity"]["method"].startswith(
        "Theoretical"
    )