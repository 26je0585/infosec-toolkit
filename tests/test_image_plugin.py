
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


def test_truncated_png_returns_structural_warning_instead_of_aborting(tmp_path):
    path = tmp_path / "truncated.png"
    Image.new("RGB", (16, 16), (10, 20, 30)).save(path)
    path.write_bytes(path.read_bytes()[:-12])
    result = ImagePlugin().analyze(path)
    assert result["format"] == "png"
    assert result["structure_analysis"]["valid_signature"] is True
    assert result["structure_analysis"]["warnings"]


def test_export_bit_planes_writes_24_plane_images(tmp_path):
    path = tmp_path / "carrier.png"
    Image.new("RGB", (12, 9), (0b10101010, 0b01010101, 0b11110000)).save(path)
    outputs = ImagePlugin.export_bit_planes(path, tmp_path / "planes")
    assert len(outputs) == 24
    assert all(item.is_file() for item in outputs)
    with Image.open(tmp_path / "planes" / "red_bit_7.png") as plane:
        assert plane.getpixel((0, 0)) == 255


def test_jpeg_analysis_is_supported_but_embedding_is_rejected(tmp_path):
    path = tmp_path / "carrier.jpg"
    Image.new("RGB", (16, 16), "blue").save(path, quality=90)
    result = ImagePlugin().analyze(path)
    assert result["format"] == "jpeg"
    assert "structure_analysis" in result
    from infosec_toolkit.core.image_payload import ImagePayloadProcessor
    with pytest.raises(ValueError, match="PNG and BMP only"):
        ImagePayloadProcessor._load_pixels(path)


def test_export_wav_spectrogram_creates_png(tmp_path):
    import math
    import struct
    import wave
    rate = 8000
    values = [int(5000 * math.sin(2 * math.pi * 440 * index / rate)) for index in range(rate)]
    raw = b"".join(struct.pack("<h", value) for value in values)
    wav_path = tmp_path / "tone.wav"
    with wave.open(str(wav_path), "wb") as audio:
        audio.setnchannels(1)
        audio.setsampwidth(2)
        audio.setframerate(rate)
        audio.writeframes(raw)
    output = tmp_path / "tone-spectrogram.png"
    result = ImagePlugin.export_spectrogram(wav_path, output)
    assert result == output
    with Image.open(output) as image:
        assert image.width > 1 and image.height > 1


def test_image_lsb_stream_scanner_finds_planted_printable_marker():
    import numpy as np
    marker = b"%PDF-1.7 planted"
    bits = np.unpackbits(np.frombuffer(marker, dtype=np.uint8), bitorder="big")
    channel = (np.arange(bits.size, dtype=np.uint8) & 0xFE) | bits
    image_values = np.repeat(channel.reshape(1, -1, 1), 3, axis=2)
    image = Image.fromarray(image_values)
    result = ImagePlugin._lsb_stream_scan(image)
    assert result["candidate_count"] > 0
    assert any(item["type"] == "PDF" for item in result["channels"]["R"]["embedded_signatures"])


@pytest.mark.parametrize("image_format, suffix", [("GIF", ".gif"), ("TIFF", ".tif"), ("WEBP", ".webp")])
def test_analysis_only_image_formats_are_detected_by_content(tmp_path, image_format, suffix):
    path = tmp_path / ("renamed" + suffix)
    Image.new("RGB", (20, 12), (40, 80, 120)).save(path, format=image_format)

    plugin = ImagePlugin()
    assert plugin.detect_format(path) == image_format.lower()
    result = plugin.analyze(path)

    assert result["format"] == image_format.lower()
    assert result["width"] == 20
    assert result["height"] == 12
    # WebP is lossy by default; the decoded channel average may differ slightly.
    assert abs(result["channels"]["R"]["mean"] - 40) <= 5
    assert result["payload_capacity"] is None
    assert set(plugin.payload_formats) == {"png", "bmp"}
    assert any("read-only" in note for note in result["analysis_notes"])


def test_animated_gif_reports_frame_count_and_first_frame_scope(tmp_path):
    first = Image.new("RGB", (16, 16), "red")
    second = Image.new("RGB", (16, 16), "blue")
    path = tmp_path / "animated.gif"
    first.save(path, format="GIF", save_all=True, append_images=[second], duration=100, loop=0)

    result = ImagePlugin().analyze(path)

    assert result["frame_count"] == 2
    assert result["structure_analysis"]["frame_count"] == 2
    assert any("first frame only" in warning for warning in result["structure_analysis"]["warnings"])
    assert any("first frame only" in note for note in result["analysis_notes"])
