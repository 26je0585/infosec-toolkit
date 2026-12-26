from __future__ import annotations

import os

import pytest

from infosec_toolkit.core.reporting import render_report, write_json_report, write_text_report
from infosec_toolkit.core.safe_io import exclusive_binary_file, sanitize_terminal_text


def test_report_cannot_overwrite_existing_evidence_file(tmp_path):
    evidence = tmp_path / "evidence.bin"
    original = b"original evidence bytes"
    evidence.write_bytes(original)
    with pytest.raises(FileExistsError):
        write_json_report({"status": "report"}, evidence)
    assert evidence.read_bytes() == original


def test_text_report_refuses_to_overwrite_existing_report(tmp_path):
    report = tmp_path / "report.txt"
    report.write_text("keep existing report", encoding="utf-8")
    with pytest.raises(FileExistsError):
        write_text_report({"status": "new"}, report)
    assert report.read_text(encoding="utf-8") == "keep existing report"


def test_terminal_escape_sequences_are_rendered_as_text():
    hostile = "name\x1b[31mred\x1b[0m"
    clean = sanitize_terminal_text(hostile)
    assert "\\x1b" in clean
    assert "\x1b" not in clean
    assert "\x1b" not in render_report({"metadata": hostile})


def test_exclusive_output_rejects_dangling_symlink(tmp_path):
    target = tmp_path / "dangling.bin"
    link = tmp_path / "out.bin"
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError):
        pytest.skip("Symlinks are not available in this environment.")
    with pytest.raises(FileExistsError):
        with exclusive_binary_file(link) as stream:
            stream.write(b"should not follow the link")
    assert not target.exists()
    assert link.is_symlink()


def test_terminal_format_controls_are_rendered_as_text():
    hostile = "safe\u202eevil\u200btext"
    clean = sanitize_terminal_text(hostile)
    assert "\\u202e" in clean
    assert "\\u200b" in clean
    assert "\u202e" not in clean
    assert "\u200b" not in clean
