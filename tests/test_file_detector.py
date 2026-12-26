import zipfile

import pytest

from infosec_toolkit.core.file_detector import FileDetector


def create_docx_package(file_path, content_types=None):
    if content_types is None:
        content_types = b"""<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Override
    PartName="/word/document.xml"
    ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml" />
</Types>"""

    with zipfile.ZipFile(file_path, "w") as archive:
        archive.writestr("[Content_Types].xml", content_types)
        archive.writestr("word/document.xml", "<document />")


def test_detect_png(tmp_path):
    path = tmp_path / "test.bin"
    path.write_bytes(b"\x89PNG\r\n\x1a\n")

    assert FileDetector().detect(path) == "png"


def make_bmp_header(width=1, height=1):
    pixel_data = b"\x00\x00\x00\x00"
    pixel_offset = 54
    file_size = pixel_offset + len(pixel_data)
    header = (
        b"BM"
        + file_size.to_bytes(4, "little")
        + b"\x00\x00\x00\x00"
        + pixel_offset.to_bytes(4, "little")
        + (40).to_bytes(4, "little")
        + width.to_bytes(4, "little", signed=True)
        + height.to_bytes(4, "little", signed=True)
        + (1).to_bytes(2, "little")
        + (24).to_bytes(2, "little")
        + b"\x00" * 24
    )
    return header + pixel_data


def test_detect_bmp(tmp_path):
    path = tmp_path / "test.bin"
    path.write_bytes(make_bmp_header())

    assert FileDetector().detect(path) == "bmp"


@pytest.mark.parametrize("prefix", [b"BM", b"PK"])
def test_text_starting_with_binary_signature_is_still_text(tmp_path, prefix):
    path = tmp_path / "notes.txt"
    path.write_bytes(prefix + b" notes are ordinary UTF-8 text")

    assert FileDetector().detect(path) == "txt"


def test_detect_wav(tmp_path):
    path = tmp_path / "test.bin"
    path.write_bytes(
        b"RIFF"
        + (4).to_bytes(4, "little")
        + b"WAVE"
    )

    assert FileDetector().detect(path) == "wav"


def test_reject_non_wav_riff_file(tmp_path):
    path = tmp_path / "test.avi"
    path.write_bytes(
        b"RIFF"
        + (4).to_bytes(4, "little")
        + b"AVI "
    )

    with pytest.raises(ValueError):
        FileDetector().detect(path)


def test_detect_pdf(tmp_path):
    path = tmp_path / "document.bin"
    path.write_bytes(b"%PDF-1.7\n")

    assert FileDetector().detect(path) == "pdf"


def test_detect_utf8_text_even_with_wrong_extension(tmp_path):
    path = tmp_path / "notes.data"
    path.write_text(
        "A plain UTF-8 text file.\nSecond line.",
        encoding="utf-8",
    )

    assert FileDetector().detect(path) == "txt"


def test_detect_utf16_text(tmp_path):
    path = tmp_path / "unicode.data"
    path.write_text("Hello from UTF-16", encoding="utf-16")

    assert FileDetector().detect(path) == "txt"


def test_detect_docx_package(tmp_path):
    path = tmp_path / "wordfile.zip"
    create_docx_package(path)

    assert FileDetector().detect(path) == "docx"


def test_detect_regular_zip(tmp_path):
    path = tmp_path / "archive.zip"

    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("sample.txt", "hello")

    assert FileDetector().detect(path) == "zip"


def test_oversized_docx_content_types_entry_is_not_read_as_docx(tmp_path):
    path = tmp_path / "large_metadata.zip"

    oversized_content_types = (
        b"A" * (FileDetector.MAX_CONTENT_TYPES_SIZE + 1)
    )

    create_docx_package(
        path,
        content_types=oversized_content_types,
    )

    # It is still a ZIP file, but it must not be identified as DOCX.
    assert FileDetector().detect(path) == "zip"


def test_reject_unsupported_binary(tmp_path):
    path = tmp_path / "binary.bin"
    path.write_bytes(b"\x00\x01\x02\x03\xff\xfe")

    with pytest.raises(ValueError):
        FileDetector().detect(path)


def test_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        FileDetector().detect(tmp_path / "missing.bin")