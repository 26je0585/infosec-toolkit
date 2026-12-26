
import json
import hashlib

from PIL import Image

from infosec_toolkit.cli import main


def create_test_image(path):
    """Create a small PNG carrier for CLI testing."""

    Image.new(
        "RGB",
        (64, 64),
        (100, 140, 180),
    ).save(path, format="PNG")

    return path


def test_analyze_command_saves_report(tmp_path):
    carrier = create_test_image(
        tmp_path / "carrier.png"
    )

    report = tmp_path / "reports" / "report.json"

    main([
        "analyze",
        str(carrier),
        "--report",
        str(report),
    ])

    assert report.exists()

    report_data = json.loads(
        report.read_text(encoding="utf-8")
    )

    assert report_data["format"] == "png"
    assert report_data["width"] == 64
    assert report_data["height"] == 64


def test_legacy_analysis_command_still_works(
    tmp_path,
    capsys,
):
    carrier = create_test_image(
        tmp_path / "carrier.png"
    )

    # Old syntax without the analyze subcommand.
    main([str(carrier)])

    captured = capsys.readouterr()

    assert "Detected format: PNG" in captured.out
    assert "Selected plugin: Image Plugin" in captured.out


def test_cli_embedding_and_extraction_round_trip(
    tmp_path,
    capsys,
):
    carrier = create_test_image(
        tmp_path / "carrier.png"
    )

    payload = tmp_path / "secret.txt"
    payload.write_text(
        "LIKITH",
        encoding="utf-8",
    )

    embedded_image = tmp_path / "embedded.png"

    # Test the embed command.
    main([
        "embed",
        str(carrier),
        str(payload),
        "--output",
        str(embedded_image),
    ])

    assert embedded_image.exists()

    captured = capsys.readouterr()

    assert "Embedding successful!" in captured.out
    expected_hash = hashlib.sha256(payload.read_bytes()).hexdigest()
    assert f"Payload SHA-256: {expected_hash}" in captured.out

    recovered_dir = tmp_path / "recovered"

    # Test the extract command.
    main([
        "extract",
        str(embedded_image),
        "--output",
        str(recovered_dir),
    ])

    recovered_file = recovered_dir / "secret.txt"

    assert recovered_file.exists()
    assert recovered_file.read_text(
        encoding="utf-8"
    ) == "LIKITH"

    captured = capsys.readouterr()

    assert "Extraction successful!" in captured.out
    assert "LIKITH" in captured.out
    assert f"Recovered SHA-256: {expected_hash}" in captured.out


def test_analyze_cli_exports_bit_planes(tmp_path, capsys):
    carrier = create_test_image(tmp_path / "planes.png")
    destination = tmp_path / "planes"
    main(["analyze", str(carrier), "--bit-planes", str(destination), "--no-exiftool"])
    assert len(list(destination.glob("*.png"))) == 24
    assert "Exported 24 bit-plane images" in capsys.readouterr().out


def test_interactive_menu_exits_cleanly_when_input_ends(monkeypatch, capsys):
    from infosec_toolkit.cli import _interactive_menu

    answers = iter(["4", ""])

    # The third input raises StopIteration; emulate terminal EOF explicitly.
    def input_with_eof(_prompt=""):
        try:
            return next(answers)
        except StopIteration as error:
            raise EOFError from error

    monkeypatch.setattr("builtins.input", input_with_eof)
    assert _interactive_menu() == 0
    assert "Goodbye." in capsys.readouterr().out


def test_menu_includes_video_verification_and_detailed_mode(monkeypatch, capsys):
    from infosec_toolkit.cli import _print_interactive_menu

    _print_interactive_menu()
    output = capsys.readouterr().out
    assert "Verify video re-encoding" in output
    assert "Exit" in output
