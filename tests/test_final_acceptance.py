from __future__ import annotations

import sys
import wave
from pathlib import Path

import numpy as np
from PIL import Image

from infosec_toolkit.cli import build_parser
from infosec_toolkit.core.header_analyzer import HeaderAnalyzer
from infosec_toolkit.core.plugin_manager import PluginManager
from infosec_toolkit.core.reporting import render_report, write_json_report, write_text_report
from infosec_toolkit.plugins.audio.plugin import AudioPlugin
from infosec_toolkit.plugins.document.text_analysis import analyze_text_content
from infosec_toolkit.plugins.image.plugin import ImagePlugin


def test_image_analysis_includes_complete_histogram_planes_and_structure(tmp_path):
    path = tmp_path / "structured.png"
    Image.new("RGB", (8, 8), (10, 21, 32)).save(path)

    result = ImagePlugin().analyze(path)

    assert len(result["channels"]["R"]["histogram_256_bins"]) == 256
    assert set(result["channels"]["R"]["bit_planes"]) == {f"bit_{index}" for index in range(8)}
    assert result["channels"]["R"]["lsb_analysis"]["one_bits"] == 0
    assert result["color_analysis"]["unique_rgb_color_count"] == 1
    assert result["structure_analysis"]["iend_found"] is True
    assert result["structure_analysis"]["crc_error_count"] == 0


def test_image_analysis_detects_bytes_after_png_iend(tmp_path):
    path = tmp_path / "appended.png"
    Image.new("RGB", (5, 5), (20, 40, 60)).save(path)
    path.write_bytes(path.read_bytes() + b"APPENDED-CONTENT")

    result = ImagePlugin().analyze(path)

    assert result["structure_analysis"]["appended_data_detected"] is True
    assert result["structure_analysis"]["trailing_bytes_after_iend"] == len(b"APPENDED-CONTENT")


def test_audio_analysis_includes_lsb_and_spectral_findings(tmp_path):
    path = tmp_path / "tone.wav"
    rate = 8000
    samples = (5000 * np.sin(2 * np.pi * 440 * np.arange(8000) / rate)).astype("<i2")
    with wave.open(str(path), "wb") as stream:
        stream.setnchannels(1)
        stream.setsampwidth(2)
        stream.setframerate(rate)
        stream.writeframes(samples.tobytes())

    result = AudioPlugin().analyze(path)
    channel = result["signal_analysis"]["channels"]["channel_1"]

    assert "lsb_analysis" in channel
    assert channel["dominant_frequency_hz"] == 440
    assert "spectral_rolloff_85_percent_hz" in channel
    assert "autocorrelation" in channel


def test_text_analysis_reports_homoglyph_and_bidi_indicators():
    result = analyze_text_content("pаypal\u202e example")

    assert result["mixed_script_token_count"] >= 1
    assert result["confusable_lookalike_count"] >= 1
    assert result["bidi_control_character_count"] == 1


def test_pdf_appended_data_check_reports_bytes_after_eof(tmp_path):
    from pypdf import PdfWriter

    path = tmp_path / "appended.pdf"
    writer = PdfWriter()
    writer.add_blank_page(width=100, height=100)
    with path.open("wb") as stream:
        writer.write(stream)
    path.write_bytes(path.read_bytes() + b"TRAILING")

    result = HeaderAnalyzer().analyze(path, "pdf")

    assert result["appended_data"]["checked"] is True
    assert result["appended_data"]["detected"] is True
    assert result["appended_data"]["appended_bytes"] >= len(b"TRAILING")


def test_report_renderer_and_exports_preserve_details(tmp_path):
    report = {
        "file_name": "sample.png",
        "channels": {"R": {"mean": 12.5, "histogram_256_bins": [0] * 256}},
        "analysis_notes": ["Review indicators in context."],
    }

    rendered = render_report(report)
    json_path = write_json_report(report, tmp_path / "report.json")
    text_path = write_text_report(report, tmp_path / "report.txt")

    assert "SAMPLE.PNG" not in rendered  # values remain values, not headings
    assert "File name" in rendered
    assert "histogram" in rendered.lower()
    assert '"file_name": "sample.png"' in json_path.read_text(encoding="utf-8")
    assert "FORENSIC ANALYSIS REPORT" in text_path.read_text(encoding="utf-8")


def test_unified_cli_has_three_core_operations():
    parser = build_parser()
    choices = parser._subparsers._group_actions[0].choices
    assert {"analyze", "embed", "extract"}.issubset(choices)


def test_plugin_manager_discovers_a_new_plugin_without_core_changes(tmp_path, monkeypatch):
    package = tmp_path / "demo_plugins"
    package.mkdir()
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "custom_plugin.py").write_text(
        '''from pathlib import Path
from typing import Any
from infosec_toolkit.core.plugin_interface import BasePlugin

class CustomPlugin(BasePlugin):
    @property
    def name(self) -> str:
        return "Custom Plugin"

    @property
    def supported_formats(self) -> tuple[str, ...]:
        return ("cstm",)

    def detect_format(self, carrier_path: Path) -> str | None:
        return "cstm" if carrier_path.read_bytes().startswith(b"CSTM") else None

    def analyze(self, carrier_path: Path) -> dict[str, Any]:
        return {"format": "cstm"}

    def embed(self, carrier_path: Path, payload_path: Path, output_path: Path, password: str | None = None) -> Path:
        output_path.write_bytes(b"CSTM" + payload_path.read_bytes())
        return output_path

    def extract(self, carrier_path: Path, output_dir: Path, password: str | None = None) -> Path:
        output_dir.mkdir(parents=True, exist_ok=True)
        output = output_dir / "recovered.bin"
        output.write_bytes(carrier_path.read_bytes()[4:])
        return output
''',
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    manager = PluginManager("demo_plugins")
    manager.discover_plugins()
    carrier = tmp_path / "opaque.data"
    carrier.write_bytes(b"CSTM payload")

    plugin, detected = manager.detect_file(carrier)

    assert detected == "cstm"
    assert plugin.name == "Custom Plugin"
    assert manager.get_plugin("cstm") is plugin


def test_payload_processor_uses_a_new_discovered_plugin_without_dispatch_changes(
    tmp_path,
    monkeypatch,
):
    from infosec_toolkit.core.payload_processor import PayloadProcessor

    package = tmp_path / "runtime_plugins"
    package.mkdir()
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "custom_plugin.py").write_text(
        '''from pathlib import Path
from typing import Any
from infosec_toolkit.core.plugin_interface import BasePlugin

class RuntimePlugin(BasePlugin):
    @property
    def name(self) -> str:
        return "Runtime Plugin"

    @property
    def supported_formats(self) -> tuple[str, ...]:
        return ("cstm",)

    def detect_format(self, carrier_path: Path) -> str | None:
        return "cstm" if carrier_path.read_bytes().startswith(b"CSTM") else None

    def analyze(self, carrier_path: Path) -> dict[str, Any]:
        return {"format": "cstm"}

    def embed(self, carrier_path: Path, payload_path: Path, output_path: Path, password: str | None = None) -> Path:
        if password is not None:
            raise ValueError("This demonstration plugin does not support encryption.")
        output_path.write_bytes(b"CSTM" + payload_path.read_bytes())
        return output_path

    def extract(self, carrier_path: Path, output_dir: Path, password: str | None = None) -> Path:
        if password is not None:
            raise ValueError("This demonstration plugin does not support encryption.")
        output_dir.mkdir(parents=True, exist_ok=True)
        output = output_dir / "runtime-payload.bin"
        output.write_bytes(carrier_path.read_bytes()[4:])
        return output
''',
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))

    original_init = PluginManager.__init__

    def use_runtime_package(self, package_name="infosec_toolkit.plugins"):
        original_init(self, package_name="runtime_plugins")

    monkeypatch.setattr(PluginManager, "__init__", use_runtime_package)

    carrier = tmp_path / "carrier.cstm"
    carrier.write_bytes(b"CSTM original carrier")
    payload = tmp_path / "payload.dat"
    payload.write_bytes(b"new format payload")
    embedded = tmp_path / "embedded.cstm"

    PayloadProcessor.embed(carrier, payload, embedded)
    recovered = PayloadProcessor.extract(embedded, tmp_path / "recovered")

    assert recovered.read_bytes() == payload.read_bytes()


def test_unified_cli_prompts_for_password_and_recovers_image_payload(tmp_path, monkeypatch, capsys):
    import infosec_toolkit.cli as cli

    carrier = tmp_path / "carrier.png"
    payload = tmp_path / "secret.txt"
    encrypted_carrier = tmp_path / "protected.png"
    payload.write_text("CLI protected sample", encoding="utf-8")
    Image.new("RGB", (128, 128), (30, 60, 90)).save(carrier)

    password_values = iter(["cli-test-password", "cli-test-password", "cli-test-password"])
    monkeypatch.setattr(cli, "getpass", lambda _prompt: next(password_values))
    class InteractiveStdin:
        @staticmethod
        def isatty() -> bool:
            return True
    monkeypatch.setattr(cli.sys, "stdin", InteractiveStdin())

    cli.main([
        "embed", str(carrier), str(payload),
        "--output", str(encrypted_carrier), "--encrypt",
    ])
    cli.main([
        "extract", str(encrypted_carrier),
        "--output-dir", str(tmp_path / "recovered"),
        "--output-name", "renamed-secret.txt",
    ])

    recovered_file = tmp_path / "recovered" / "renamed-secret.txt"
    assert recovered_file.read_text(encoding="utf-8") == "CLI protected sample"
    assert "Password-protected" not in capsys.readouterr().err


def test_signature_scanner_finds_embedded_file_signature(tmp_path):
    from infosec_toolkit.core.signature_scanner import EmbeddedSignatureScanner

    path = tmp_path / "container.bin"
    embedded_png = tmp_path / "embedded.png"
    Image.new("RGB", (3, 2), (30, 60, 90)).save(embedded_png)
    path.write_bytes(b"PREFIX" + embedded_png.read_bytes() + b"payload")
    report = EmbeddedSignatureScanner.scan(path)

    assert report["performed"] is True
    assert any(match["signature"] == "PNG image" and match["offset_bytes"] == 6 for match in report["matches"])
