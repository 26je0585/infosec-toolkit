
import pytest

from infosec_toolkit.core.file_detector import FileDetector


def test_detect_png(tmp_path):
    file_path = tmp_path / "test.png"
    file_path.write_bytes(b"\x89PNG\r\n\x1a\n")

    detector = FileDetector()

    assert detector.detect(file_path) == "png"


def test_detect_bmp(tmp_path):
    file_path = tmp_path / "test.bmp"
    file_path.write_bytes(b"BM")

    detector = FileDetector()

    assert detector.detect(file_path) == "bmp"


def test_unsupported_file(tmp_path):
    file_path = tmp_path / "test.txt"
    file_path.write_text("Hello")

    detector = FileDetector()

    with pytest.raises(ValueError):
        detector.detect(file_path)


def test_missing_file(tmp_path):
    file_path = tmp_path / "missing.png"

    detector = FileDetector()

    with pytest.raises(FileNotFoundError):
        detector.detect(file_path)
