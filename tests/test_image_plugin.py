
import pytest
from PIL import Image

from infosec_toolkit.plugins.image.plugin import ImagePlugin


def test_analyze_png(tmp_path):
    image_path = tmp_path / "test.png"
    Image.new("RGB", (10, 8), (10, 20, 30)).save(image_path)

    plugin = ImagePlugin()
    result = plugin.analyze(image_path)

    assert result["format"] == "png"
    assert result["width"] == 10
    assert result["height"] == 8
    assert result["pixel_count"] == 80
    assert result["channels"]["R"]["mean"] == 10
    assert result["channels"]["G"]["mean"] == 20
    assert result["channels"]["B"]["mean"] == 30


def test_analyze_bmp(tmp_path):
    image_path = tmp_path / "test.bmp"
    Image.new("RGB", (5, 5), "red").save(image_path)

    plugin = ImagePlugin()
    result = plugin.analyze(image_path)

    assert result["format"] == "bmp"
    assert result["width"] == 5
    assert result["height"] == 5


def test_lsb_parity_distribution(tmp_path):
    image_path = tmp_path / "parity.png"
    Image.new("RGB", (2, 2), (2, 3, 4)).save(image_path)

    result = ImagePlugin().analyze(image_path)

    assert result["channels"]["R"]["lsb_parity"]["even_values"] == 4
    assert result["channels"]["R"]["lsb_parity"]["odd_values"] == 0

    assert result["channels"]["G"]["lsb_parity"]["even_values"] == 0
    assert result["channels"]["G"]["lsb_parity"]["odd_values"] == 4


def test_reject_invalid_image(tmp_path):
    image_path = tmp_path / "invalid.png"
    image_path.write_text("This is not an image")

    with pytest.raises(ValueError):
        ImagePlugin().analyze(image_path)


def test_reject_missing_image(tmp_path):
    image_path = tmp_path / "missing.png"

    with pytest.raises(FileNotFoundError):
        ImagePlugin().analyze(image_path)
