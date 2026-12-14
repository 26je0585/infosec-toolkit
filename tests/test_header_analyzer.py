
from infosec_toolkit.core.header_analyzer import HeaderAnalyzer


PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
PNG_IEND = b"\x00\x00\x00\x00IEND\xaeB`\x82"


def test_png_detects_appended_bytes(tmp_path):
    file_path = tmp_path / "test.png"

    file_path.write_bytes(
        PNG_SIGNATURE + PNG_IEND + b"EXTRA"
    )

    analyzer = HeaderAnalyzer()
    report = analyzer.analyze(file_path, "png")

    assert report["header"]["signature_matches"] is True
    assert report["appended_data"]["checked"] is True
    assert report["appended_data"]["detected"] is True
    assert report["appended_data"]["appended_bytes"] == 5


def test_png_without_appended_bytes(tmp_path):
    file_path = tmp_path / "test.png"

    file_path.write_bytes(
        PNG_SIGNATURE + PNG_IEND
    )

    analyzer = HeaderAnalyzer()
    report = analyzer.analyze(file_path, "png")

    assert report["appended_data"]["detected"] is False
    assert report["appended_data"]["appended_bytes"] == 0


def test_bmp_detects_appended_bytes(tmp_path):
    file_path = tmp_path / "test.bmp"

    bmp_header = (
        b"BM"
        + (14).to_bytes(4, "little")
        + b"\x00" * 8
    )

    file_path.write_bytes(bmp_header + b"EXTRA")

    analyzer = HeaderAnalyzer()
    report = analyzer.analyze(file_path, "bmp")

    assert report["header"]["signature_matches"] is True
    assert report["container_size_check"]["status"] == (
        "extra_bytes_after_declared_container"
    )
    assert report["appended_data"]["detected"] is True
    assert report["appended_data"]["appended_bytes"] == 5


def test_wav_detects_appended_bytes(tmp_path):
    file_path = tmp_path / "test.wav"

    wav_header = (
        b"RIFF"
        + (4).to_bytes(4, "little")
        + b"WAVE"
    )

    file_path.write_bytes(wav_header + b"EXTRA")

    analyzer = HeaderAnalyzer()
    report = analyzer.analyze(file_path, "wav")

    assert report["header"]["signature_matches"] is True
    assert report["appended_data"]["detected"] is True
    assert report["appended_data"]["appended_bytes"] == 5
