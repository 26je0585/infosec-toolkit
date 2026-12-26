from __future__ import annotations

import zipfile

import pytest

from infosec_toolkit.plugins.archive.plugin import ZipArchivePlugin


def test_archive_report_lists_members_and_flags_suspicious_names(tmp_path):
    path = tmp_path / "sample.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("normal/readme.txt", "hello")
        archive.writestr("../escape.txt", "do not extract")
    report = ZipArchivePlugin().analyze(path)["archive"]
    assert report["member_count"] == 2
    assert report["crc_integrity_check"] == "passed"
    assert any("path_traversal_component" in item["findings"] for item in report["suspicious_member_names"])


def test_archive_reports_appended_data_after_end_record(tmp_path):
    path = tmp_path / "appended.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("note.txt", "content")
    with path.open("ab") as stream:
        stream.write(b"X" * (2 * 1024 * 1024))
    report = ZipArchivePlugin().analyze(path)["archive"]
    assert report["trailing_bytes_after_eocd"] == 2 * 1024 * 1024


def test_archive_plugin_embeds_and_extracts_payload(tmp_path):
    plugin = ZipArchivePlugin()
    carrier = tmp_path / "carrier.zip"
    payload = tmp_path / "notes.txt"
    output = tmp_path / "embedded.zip"
    payload.write_text("ZIP payload round trip", encoding="utf-8")
    with zipfile.ZipFile(carrier, "w") as archive:
        archive.writestr("readme.txt", "Original archive content")

    plugin.embed(carrier, payload, output)
    recovered = plugin.extract(output, tmp_path / "recovered")

    assert recovered.read_bytes() == payload.read_bytes()
    with zipfile.ZipFile(output) as archive:
        assert "readme.txt" in archive.namelist()
        assert ZipArchivePlugin and "_infosec/InfosecToolkitPayload.ifspayld" in archive.namelist()
