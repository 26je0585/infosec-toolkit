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


def test_archive_plugin_refuses_embedding_and_extraction(tmp_path):
    plugin = ZipArchivePlugin()
    with pytest.raises(NotImplementedError):
        plugin.embed(tmp_path / "a.zip", tmp_path / "payload", tmp_path / "out.zip")
    with pytest.raises(NotImplementedError):
        plugin.extract(tmp_path / "a.zip", tmp_path / "out")
