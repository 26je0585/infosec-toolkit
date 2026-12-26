import zipfile

import pytest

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
