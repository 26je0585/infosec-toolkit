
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
        "--output-dir",
        str(recovered_dir),
        "--carrier-dir",
        str(tmp_path / "carrier-copies"),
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



def test_analysis_saved_report_suppresses_terminal_report_body(tmp_path, capsys):
    carrier = create_test_image(tmp_path / "saved-report.png")
    report = tmp_path / "saved-report.json"
    text_report = tmp_path / "saved-report.txt"

    main([
        "analyze", str(carrier), "--no-exiftool",
        "--report", str(report), "--text-report", str(text_report),
    ])

    output = capsys.readouterr().out
    assert "Detected format: PNG" in output
    assert "Selected plugin: Image Plugin" in output
    assert "PNG FORENSIC ANALYSIS" in output
    assert "Key findings" in output
    assert "FULL FORENSIC REPORT" not in output
    assert "Complete JSON report saved to:" in output
    assert "Human-readable report saved to:" in output
    assert report.is_file()
    assert text_report.is_file()


def test_compact_report_has_separate_flag_and_key_findings_sections():
    from infosec_toolkit.core.reporting import render_report

    data = {
        "file_name": "12_jpeg_appended.jpg",
        "format": "jpeg",
        "file_size_bytes": 5058,
        "header_analysis": {
            "appended_data": {
                "checked": True,
                "detected": True,
                "appended_bytes": 18,
                "offset_bytes": 5040,
                "text_preview": "FLAG{jpeg_tail_12}",
                "method": "JPEG EOI marker",
                "note": "Non-whitespace bytes follow the final JPEG EOI marker.",
            }
        },
    }

    output = render_report(data)
    assert "FLAG CANDIDATES" in output
    assert "FLAG{jpeg_tail_12}" in output
    assert "Key findings" in output
    assert "Readable appended text at byte offset 5,040" in output


def test_analysis_full_report_can_be_requested_while_saving(tmp_path, capsys):
    carrier = create_test_image(tmp_path / "full-report.png")
    report = tmp_path / "full-report.json"

    main(["analyze", str(carrier), "--no-exiftool", "--report", str(report), "--full-report"])

    output = capsys.readouterr().out
    assert "PNG FULL FORENSIC REPORT" in output
    assert "Complete JSON report saved to:" in output


def test_extract_supports_custom_filename_and_safe_repeated_extraction(tmp_path, capsys):
    carrier = create_test_image(tmp_path / "carrier.png")
    payload = tmp_path / "secret.txt"
    payload.write_text("filename handling works", encoding="utf-8")
    embedded = tmp_path / "embedded.png"
    main(["embed", str(carrier), str(payload), "--output", str(embedded)])

    output_dir = tmp_path / "extracted"
    main([
        "extract", str(embedded), "--output-dir", str(output_dir),
        "--output-name", "renamed-message.txt",
        "--carrier-dir", str(tmp_path / "carrier-copies"),
    ])
    custom = output_dir / "renamed-message.txt"
    assert custom.is_file()
    assert custom.read_text(encoding="utf-8") == "filename handling works"

    main(["extract", str(embedded), "--output-dir", str(output_dir), "--carrier-dir", str(tmp_path / "carrier-copies")])
    main(["extract", str(embedded), "--output-dir", str(output_dir), "--carrier-dir", str(tmp_path / "carrier-copies")])
    default_first = output_dir / "secret.txt"
    default_second = output_dir / "secret (2).txt"
    assert default_first.is_file()
    assert default_second.is_file()
    assert default_first.read_bytes() == payload.read_bytes()
    assert default_second.read_bytes() == payload.read_bytes()


def test_extract_custom_filename_rejects_path_and_does_not_overwrite(tmp_path):
    import pytest
    from infosec_toolkit.core.payload_processor import PayloadProcessor

    carrier = create_test_image(tmp_path / "carrier.png")
    payload = tmp_path / "secret.txt"
    payload.write_text("safe filename", encoding="utf-8")
    embedded = tmp_path / "embedded.png"
    PayloadProcessor.embed(carrier, payload, embedded)
    output_dir = tmp_path / "extracted"

    with pytest.raises(ValueError, match="simple name"):
        PayloadProcessor.extract(embedded, output_dir, output_name="../outside.txt")

    target = output_dir / "chosen.txt"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("keep existing", encoding="utf-8")
    with pytest.raises(FileExistsError):
        PayloadProcessor.extract(embedded, output_dir, output_name="chosen.txt")
    assert target.read_text(encoding="utf-8") == "keep existing"


def test_extract_keeps_carrier_and_recovered_payload_in_separate_dirs_and_avoids_merging(tmp_path, capsys):
    import pytest

    carrier = create_test_image(tmp_path / "carrier.png")
    payload = tmp_path / "secret.txt"
    payload.write_text("keep carrier and payload separate", encoding="utf-8")
    embedded = tmp_path / "embedded-carrier.png"
    main(["embed", str(carrier), str(payload), "--output", str(embedded)])

    extracted_dir = tmp_path / "outputs" / "extracted"
    carriers_dir = tmp_path / "outputs" / "carriers"

    for _ in range(2):
        main([
            "extract", str(embedded),
            "--output-dir", str(extracted_dir),
            "--carrier-dir", str(carriers_dir),
        ])

    # Recovered payloads and carrier copies stay in separate directories.
    assert (extracted_dir / "secret.txt").read_text(encoding="utf-8") == payload.read_text(encoding="utf-8")
    assert (extracted_dir / "secret (2).txt").read_text(encoding="utf-8") == payload.read_text(encoding="utf-8")
    assert (carriers_dir / "embedded-carrier.png").read_bytes() == embedded.read_bytes()
    assert (carriers_dir / "embedded-carrier (2).png").read_bytes() == embedded.read_bytes()
    assert not (extracted_dir / "embedded-carrier.png").exists()
    assert not (carriers_dir / "secret.txt").exists()

    # Nested/equal destinations are rejected rather than allowing one output tree to merge into the other.
    exit_code = main([
        "extract", str(embedded),
        "--output-dir", str(tmp_path / "outputs"),
        "--carrier-dir", str(tmp_path / "outputs" / "carriers"),
    ])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert "separate, non-overlapping directories" in captured.err
    assert not (tmp_path / "outputs" / "secret (3).txt").exists()


def test_extract_defaults_to_separate_extracted_and_carrier_folders(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    carrier = create_test_image(tmp_path / "carrier.png")
    payload = tmp_path / "secret.txt"
    payload.write_text("default folder separation", encoding="utf-8")
    embedded = tmp_path / "embedded.png"
    main(["embed", str(carrier), str(payload), "--output", str(embedded)])

    main(["extract", str(embedded)])

    recovered = tmp_path / "outputs" / "extracted" / "secret.txt"
    carrier_copy = tmp_path / "outputs" / "carriers" / "embedded.png"
    assert recovered.read_text(encoding="utf-8") == "default folder separation"
    assert carrier_copy.read_bytes() == embedded.read_bytes()
    # pathlib prints native separators, so normalise before asserting paths.
    output = capsys.readouterr().out.replace("\\", "/")
    assert "Carrier copy: outputs/carriers/embedded.png" in output
    assert "Recovered file: outputs/extracted/secret.txt" in output
