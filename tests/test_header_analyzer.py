import zipfile

import pytest
from PIL import Image

from infosec_toolkit.core.header_analyzer import HeaderAnalyzer


PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
PNG_IEND = b"\x00\x00\x00\x00IEND\xaeB`\x82"


def create_docx_package(file_path):
    content_types = b'''<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml" />
</Types>'''
    with zipfile.ZipFile(file_path, "w") as archive:
        archive.writestr("[Content_Types].xml", content_types)
        archive.writestr("word/document.xml", "<document />")


def test_png_detects_appended_bytes(tmp_path):
    path = tmp_path / "test.png"
    path.write_bytes(PNG_SIGNATURE + PNG_IEND + b"EXTRA")
    report = HeaderAnalyzer().analyze(path, "png")
    assert report["header"]["signature_matches"] is True
    assert report["appended_data"]["detected"] is True
    assert report["appended_data"]["appended_bytes"] == 5


def test_png_without_appended_bytes(tmp_path):
    path = tmp_path / "test.png"
    path.write_bytes(PNG_SIGNATURE + PNG_IEND)
    report = HeaderAnalyzer().analyze(path, "png")
    assert report["appended_data"]["detected"] is False
    assert report["appended_data"]["appended_bytes"] == 0


def test_bmp_detects_appended_bytes(tmp_path):
    path = tmp_path / "test.bmp"
    bmp_header = b"BM" + (14).to_bytes(4, "little") + b"\x00" * 8
    path.write_bytes(bmp_header + b"EXTRA")
    report = HeaderAnalyzer().analyze(path, "bmp")
    assert report["container_size_check"]["status"] == "extra_bytes_after_declared_container"
    assert report["appended_data"]["appended_bytes"] == 5


def test_wav_detects_appended_bytes(tmp_path):
    path = tmp_path / "test.wav"
    path.write_bytes(b"RIFF" + (4).to_bytes(4, "little") + b"WAVE" + b"EXTRA")
    report = HeaderAnalyzer().analyze(path, "wav")
    assert report["appended_data"]["detected"] is True
    assert report["appended_data"]["appended_bytes"] == 5


def test_text_file_header_is_accepted(tmp_path):
    path = tmp_path / "readme.txt"
    path.write_text("Text content", encoding="utf-8")
    report = HeaderAnalyzer().analyze(path, "txt")
    assert report["header"]["signature_matches"] is True
    assert report["appended_data"]["checked"] is False


def test_docx_package_header_is_accepted(tmp_path):
    path = tmp_path / "sample.docx"
    create_docx_package(path)
    report = HeaderAnalyzer().analyze(path, "docx")
    assert report["header"]["signature_matches"] is True
    assert report["appended_data"]["checked"] is True
    assert report["appended_data"]["detected"] is False
    assert report["appended_data"]["appended_bytes"] == 0


def test_wrong_format_is_rejected(tmp_path):
    path = tmp_path / "file.txt"
    path.write_text("plain text", encoding="utf-8")
    with pytest.raises(ValueError, match="does not match"):
        HeaderAnalyzer().analyze(path, "pdf")


def test_pdf_detects_two_megabytes_of_appended_data(tmp_path):
    path = tmp_path / "large-append.pdf"
    # A minimal marker fixture keeps this test focused on reverse EOF scanning.
    path.write_bytes(b"%PDF-1.7\n%%EOF\n" + b"X" * (2 * 1024 * 1024))
    result = HeaderAnalyzer().analyze(path, "pdf")
    assert result["appended_data"]["detected"] is True
    assert result["appended_data"]["appended_bytes"] == 2 * 1024 * 1024 + 1


def test_jpeg_printable_appended_text_is_available_for_key_findings(tmp_path):
    path = tmp_path / "appended.jpg"
    Image.new("RGB", (8, 8), (30, 60, 90)).save(path, format="JPEG")
    flag = b"FLAG{jpeg_tail_12}"
    with path.open("ab") as stream:
        stream.write(flag)

    result = HeaderAnalyzer().analyze(path, "jpeg")
    appended = result["appended_data"]

    assert appended["detected"] is True
    assert appended["appended_bytes"] == len(flag)
    assert appended["text_preview"] == flag.decode("ascii")


def test_docx_detects_two_megabytes_of_appended_data(tmp_path):
    path = tmp_path / "large-append.docx"
    create_docx_package(path)
    with path.open("ab") as output:
        output.write(b"Z" * (2 * 1024 * 1024))
    from infosec_toolkit.core.file_detector import FileDetector
    assert FileDetector().detect(path) == "docx"
    result = HeaderAnalyzer().analyze(path, "docx")
    assert result["appended_data"]["detected"] is True
    assert result["appended_data"]["appended_bytes"] == 2 * 1024 * 1024
