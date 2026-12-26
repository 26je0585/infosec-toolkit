
import json
from types import SimpleNamespace

from infosec_toolkit.core.exiftool_analyzer import ExifToolAnalyzer


def test_exiftool_not_installed(tmp_path, monkeypatch):
    image_path = tmp_path / "sample.png"
    image_path.write_bytes(b"sample")

    monkeypatch.setattr(
        "infosec_toolkit.core.exiftool_analyzer.shutil.which",
        lambda name: None,
    )

    result = ExifToolAnalyzer().analyze(image_path)

    assert result["available"] is False
    assert result["status"] == "not_installed"
    assert result["metadata"] == {}


def test_exiftool_returns_filtered_metadata(tmp_path, monkeypatch):
    image_path = tmp_path / "sample.png"
    image_path.write_bytes(b"sample")

    sample_metadata = [
        {
            "SourceFile": str(image_path),
            "EXIF:Make": "Example Camera",
            "EXIF:GPSLatitude": "12.34",
            "MakerNotes:Example": "Private data",
        }
    ]

    monkeypatch.setattr(
        "infosec_toolkit.core.exiftool_analyzer.shutil.which",
        lambda name: "/usr/bin/exiftool",
    )

    monkeypatch.setattr(
        "infosec_toolkit.core.exiftool_analyzer.subprocess.run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0,
            stdout=json.dumps(sample_metadata),
            stderr="",
        ),
    )

    result = ExifToolAnalyzer().analyze(image_path)

    assert result["status"] == "completed"
    assert result["metadata"]["EXIF:Make"] == "Example Camera"
    assert "EXIF:GPSLatitude" not in result["metadata"]
    assert "MakerNotes:Example" not in result["metadata"]


def test_exiftool_command_failure(tmp_path, monkeypatch):
    image_path = tmp_path / "sample.png"
    image_path.write_bytes(b"sample")

    monkeypatch.setattr(
        "infosec_toolkit.core.exiftool_analyzer.shutil.which",
        lambda name: "/usr/bin/exiftool",
    )

    monkeypatch.setattr(
        "infosec_toolkit.core.exiftool_analyzer.subprocess.run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=1,
            stdout="",
            stderr="ExifTool error",
        ),
    )

    result = ExifToolAnalyzer().analyze(image_path)

    assert result["available"] is True
    assert result["status"] == "failed"
    assert result["metadata"] == {}
    assert result["message"] == "ExifTool error"


def test_exiftool_invalid_json(tmp_path, monkeypatch):
    image_path = tmp_path / "sample.png"
    image_path.write_bytes(b"sample")

    monkeypatch.setattr(
        "infosec_toolkit.core.exiftool_analyzer.shutil.which",
        lambda name: "/usr/bin/exiftool",
    )

    monkeypatch.setattr(
        "infosec_toolkit.core.exiftool_analyzer.subprocess.run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0,
            stdout="not valid json",
            stderr="",
        ),
    )

    result = ExifToolAnalyzer().analyze(image_path)

    assert result["status"] == "invalid_output"
    assert result["metadata"] == {}


def test_exiftool_places_option_terminator_before_filename(tmp_path, monkeypatch):
    image_path = tmp_path / "-sample.png"
    image_path.write_bytes(b"sample")
    captured = {}
    monkeypatch.setattr("infosec_toolkit.core.exiftool_analyzer.shutil.which", lambda name: "/usr/bin/exiftool")
    def fake_run(command, **kwargs):
        captured["command"] = command
        return SimpleNamespace(returncode=0, stdout='[{"SourceFile":"x","File:FileType":"PNG"}]', stderr="")
    monkeypatch.setattr("infosec_toolkit.core.exiftool_analyzer.subprocess.run", fake_run)
    result = ExifToolAnalyzer().analyze(image_path)
    assert result["status"] == "completed"
    assert captured["command"][-2] == "--"
    assert captured["command"][-1] == str(image_path.resolve())
