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


def test_archive_scans_embedded_member_signatures_without_extracting(tmp_path):
    from infosec_toolkit.core.reporting import build_compact_summary

    path = tmp_path / "signatures.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("payload.bin", b"IFSPAYLD" + b"\x00" * 32)
        archive.writestr("tools/review.exe", b"MZ" + b"\x00" * 32)

    analysis = ZipArchivePlugin().analyze(path)
    findings = analysis["archive"]["embedded_signature_findings"]
    assert any("IFSPAYLD" in item["types"] for item in findings)
    assert any("MZ" in item["types"] for item in findings)
    report = build_compact_summary(analysis)
    assert any(
        severity == "REVIEW" and "toolkit payload markers" in message
        for severity, message in report["review_points"]
    )
    assert any(
        severity == "REVIEW" and "executable-file signatures" in message
        for severity, message in report["review_points"]
    )
