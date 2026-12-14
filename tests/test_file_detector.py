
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


def test_detect_wav(tmp_path):
    file_path = tmp_path / "test.wav"

    file_path.write_bytes(
        b"RIFF"
        + (4).to_bytes(4, "little")
        + b"WAVE"
    )

    detector = FileDetector()

    assert detector.detect(file_path) == "wav"


def test_reject_non_wav_riff_file(tmp_path):
    file_path = tmp_path / "test.avi"

    file_path.write_bytes(
        b"RIFF"
        + (4).to_bytes(4, "little")
        + b"AVI "
    )

    detector = FileDetector()

    with pytest.raises(ValueError):
        detector.detect(file_path)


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
