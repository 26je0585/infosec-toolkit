from __future__ import annotations

import shutil
import wave
from pathlib import Path

import numpy as np
import pytest
from PIL import Image
from docx import Document
from pypdf import PdfWriter

from infosec_toolkit.core.document_payload import DocumentPayloadProcessor
from infosec_toolkit.core.header_analyzer import HeaderAnalyzer
from infosec_toolkit.core.image_payload import ImagePayloadProcessor
from infosec_toolkit.core.payload_crypto import PayloadCrypto
from infosec_toolkit.core.reporting import build_compact_summary
from infosec_toolkit.core.text_payload import TextPayloadProcessor
from infosec_toolkit.plugins.audio.plugin import AudioPlugin
from infosec_toolkit.plugins.image.plugin import ImagePlugin


def _write_wav(path: Path, frames: int = 4096, channels: int = 2) -> None:
    samples = np.zeros((frames, channels), dtype="<i2")
    samples[:, 0] = (np.arange(frames) % 700).astype(np.int16)
    if channels > 1:
        samples[:, 1] = (np.arange(frames) % 900).astype(np.int16)
    with wave.open(str(path), "wb") as output:
        output.setnchannels(channels)
        output.setsampwidth(2)
        output.setframerate(16000)
        output.writeframes(samples.tobytes())


def test_interleaved_image_toolkit_marker_reaches_compact_report(tmp_path: Path) -> None:
    carrier = tmp_path / "carrier.png"
    payload = tmp_path / "payload.txt"
    embedded = tmp_path / "embedded.png"
    Image.new("RGB", (128, 128), (90, 120, 150)).save(carrier)
    payload.write_text("report regression payload", encoding="utf-8")
    ImagePayloadProcessor.embed(carrier, payload, embedded)

    analysis = ImagePlugin().analyze(embedded)
    summary = build_compact_summary(analysis)

    assert any(
        level == "REVIEW" and "toolkit payload marker" in message
        for level, message in summary["review_points"]
    )


def test_appended_png_zip_tail_reaches_compact_report(tmp_path: Path) -> None:
    carrier = tmp_path / "tail.png"
    Image.new("RGB", (24, 24), (10, 20, 30)).save(carrier)
    carrier.write_bytes(carrier.read_bytes() + b"PK\x03\x04" + b"archive-tail")

    analysis = ImagePlugin().analyze(carrier)
    analysis["header_analysis"] = HeaderAnalyzer().analyze(carrier, "png")
    summary = build_compact_summary(analysis)

    assert any(level == "REVIEW" and "Appended data detected" in message for level, message in summary["review_points"])
    assert any(level == "REVIEW" and "ZIP local file header" in message for level, message in summary["review_points"])


def test_appended_wav_zip_tail_reaches_compact_report(tmp_path: Path) -> None:
    carrier = tmp_path / "tail.wav"
    _write_wav(carrier)
    with carrier.open("ab") as output:
        output.write(b"PK\x03\x04" + b"archive-tail")

    analysis = AudioPlugin().analyze(carrier)
    analysis["header_analysis"] = HeaderAnalyzer().analyze(carrier, "wav")
    summary = build_compact_summary(analysis)

    assert any(level == "REVIEW" and "Appended data detected" in message for level, message in summary["review_points"])


def test_text_payload_rejects_oversized_zero_width_expansion_before_reading(monkeypatch, tmp_path: Path) -> None:
    carrier = tmp_path / "carrier.txt"
    payload = tmp_path / PayloadCrypto.WRAPPED_FILENAME
    output = tmp_path / "output.txt"
    carrier.write_text("ordinary carrier text", encoding="utf-8")
    with payload.open("wb") as stream:
        stream.truncate(10 * 1024 * 1024)

    def fail_if_decoded(_data: bytes):
        raise AssertionError("The carrier should be rejected before decoding or allocating the hidden string.")

    monkeypatch.setattr(TextPayloadProcessor, "_decode_carrier", staticmethod(fail_if_decoded))
    with pytest.raises(ValueError, match="zero-width text carrier"):
        TextPayloadProcessor.embed(carrier, payload, output)
    assert not output.exists()


def test_renamed_pdf_carrier_uses_detected_content_for_embed_and_extract(tmp_path: Path) -> None:
    pdf_path = tmp_path / "source.pdf"
    renamed = tmp_path / "renamed-carrier.data"
    payload = tmp_path / "message.txt"
    embedded = tmp_path / "embedded.pdf"
    renamed_embedded = tmp_path / "embedded-carrier.data"
    writer = PdfWriter()
    writer.add_blank_page(width=72, height=72)
    with pdf_path.open("wb") as stream:
        writer.write(stream)
    shutil.copyfile(pdf_path, renamed)
    payload.write_text("PDF format detection by content", encoding="utf-8")

    DocumentPayloadProcessor.embed(renamed, payload, embedded)
    shutil.copyfile(embedded, renamed_embedded)
    recovered = DocumentPayloadProcessor.extract(renamed_embedded, tmp_path / "recovered")

    assert recovered.read_text(encoding="utf-8") == "PDF format detection by content"


def test_renamed_docx_carrier_uses_detected_content_for_embed_and_extract(tmp_path: Path) -> None:
    docx_path = tmp_path / "source.docx"
    renamed = tmp_path / "renamed-carrier.data"
    payload = tmp_path / "message.txt"
    embedded = tmp_path / "embedded.docx"
    renamed_embedded = tmp_path / "embedded-carrier.data"
    document = Document()
    document.add_paragraph("A valid DOCX carrier.")
    document.save(docx_path)
    shutil.copyfile(docx_path, renamed)
    payload.write_text("DOCX format detection by content", encoding="utf-8")

    DocumentPayloadProcessor.embed(renamed, payload, embedded)
    shutil.copyfile(embedded, renamed_embedded)
    recovered = DocumentPayloadProcessor.extract(renamed_embedded, tmp_path / "recovered")

    assert recovered.read_text(encoding="utf-8") == "DOCX format detection by content"


def test_pdf_attachment_stream_over_32_mib_is_within_shared_extraction_limit() -> None:
    class Stream(dict):
        def __init__(self, payload: bytes):
            super().__init__()
            self._data = payload

    raw = b"R" * (33 * 1024 * 1024)
    decoded = DocumentPayloadProcessor._bounded_embedded_stream(
        Stream(raw), DocumentPayloadProcessor.MAX_DOCUMENT_PAYLOAD_SIZE + 4096
    )
    assert len(decoded) == len(raw)
    assert decoded[:4] == b"RRRR"


def test_csprng_position_selection_is_deterministic_unique_and_keyed() -> None:
    first_key = b"a" * 32
    second_key = b"b" * 32
    first = PayloadCrypto.csprng_permuted_indices(500, 1200, first_key)
    repeat = PayloadCrypto.csprng_permuted_indices(500, 1200, first_key)
    other = PayloadCrypto.csprng_permuted_indices(500, 1200, second_key)

    assert first.tolist() == repeat.tolist()
    assert len(set(first.tolist())) == 500
    assert set(first.tolist()).issubset(set(range(1200)))
    assert first.tolist() != other.tolist()


def test_v3_envelope_uses_csprng_position_version_and_is_authenticated() -> None:
    password = "correct-horse-battery"
    plaintext = b"test package"
    encrypted = PayloadCrypto.encrypt(plaintext, password)
    info = PayloadCrypto.inspect_header(encrypted[:PayloadCrypto.HEADER.size])

    assert info["version"] == 3
    assert PayloadCrypto.decrypt(encrypted, password) == plaintext
    with pytest.raises(ValueError, match="incorrect or encrypted payload"):
        PayloadCrypto.decrypt(encrypted, "not-the-right-password")


def test_wav_lsb_marker_in_later_window_is_reported(monkeypatch, tmp_path: Path) -> None:
    carrier = tmp_path / "later-window.wav"
    samples = np.zeros(4096, dtype="<i2")
    marker = b"IFSPAYLD"
    bits = np.unpackbits(np.frombuffer(marker, dtype=np.uint8), bitorder="big")
    sample_values = samples.view(np.uint16)
    sample_values[3000:3000 + bits.size] = bits.astype(np.uint16)
    with wave.open(str(carrier), "wb") as output:
        output.setnchannels(1)
        output.setsampwidth(2)
        output.setframerate(16000)
        output.writeframes(samples.tobytes())

    monkeypatch.setattr(AudioPlugin, "MAX_ANALYSIS_FRAMES", 512)
    analysis = AudioPlugin().analyze(carrier)
    channel_scan = analysis["signal_analysis"]["channels"]["channel_1"]["lsb_stream_scan"]

    assert analysis["signal_analysis"]["sample_count_per_channel"] == 4096
    assert analysis["signal_analysis"]["analysis_window_count"] == 8
    assert any(item["signature"] == "IFSPAYLD" for item in channel_scan["signature_matches"])


def test_34_mib_pdf_payload_round_trips(tmp_path: Path) -> None:
    pdf_path = tmp_path / "source.pdf"
    payload = tmp_path / "large-payload.bin"
    embedded = tmp_path / "embedded.pdf"
    writer = PdfWriter()
    writer.add_blank_page(width=72, height=72)
    with pdf_path.open("wb") as stream:
        writer.write(stream)
    payload.write_bytes(bytes((index * 31 + 7) % 256 for index in range(34 * 1024 * 1024)))

    DocumentPayloadProcessor.embed_pdf(pdf_path, payload, embedded)
    recovered = DocumentPayloadProcessor.extract_pdf(embedded, tmp_path / "recovered-large")

    assert recovered.stat().st_size == payload.stat().st_size
    assert recovered.read_bytes() == payload.read_bytes()


def test_version_two_envelope_and_position_schedule_remain_supported() -> None:
    password = "correct-horse-battery"
    salt = b"v" * PayloadCrypto.SALT_SIZE
    nonce = b"n" * PayloadCrypto.NONCE_SIZE
    plaintext = b"previous version payload"
    ciphertext_size = len(plaintext) + PayloadCrypto.TAG_SIZE
    header = PayloadCrypto.HEADER.pack(
        PayloadCrypto.MAGIC, PayloadCrypto.PREVIOUS_VERSION, ciphertext_size,
        PayloadCrypto.MEMORY_COST_KIB, PayloadCrypto.ITERATIONS, PayloadCrypto.LANES, 0,
    )
    key = PayloadCrypto.derive_encryption_key(password, salt, PayloadCrypto.PREVIOUS_VERSION)
    associated_data = header + salt + nonce
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    envelope = associated_data + AESGCM(key).encrypt(nonce, plaintext, associated_data)

    assert PayloadCrypto.decrypt(envelope, password) == plaintext
    position_key = PayloadCrypto.derive_position_key(password, salt, PayloadCrypto.PREVIOUS_VERSION)
    assert PayloadCrypto.position_indices(100, 200, position_key, PayloadCrypto.PREVIOUS_VERSION).tolist() == PayloadCrypto.permuted_indices(100, 200, position_key).tolist()


def test_pdf_attachment_with_windows_executable_signature_is_reported(tmp_path: Path) -> None:
    from infosec_toolkit.core.reporting import build_compact_summary
    from infosec_toolkit.plugins.document.plugin import DocumentPlugin

    pdf = tmp_path / "with-executable-attachment.pdf"
    writer = PdfWriter()
    writer.add_blank_page(width=72, height=72)
    writer.add_attachment("review-copy.exe", b"MZ" + b"\x00" * 64)
    with pdf.open("wb") as stream:
        writer.write(stream)

    report = build_compact_summary(DocumentPlugin().analyze(pdf))
    assert any(
        severity == "REVIEW" and "executable-file signature" in message
        for severity, message in report["review_points"]
    )


def test_docx_embedded_object_is_reported(tmp_path: Path) -> None:
    import zipfile
    from docx import Document
    from infosec_toolkit.core.reporting import build_compact_summary
    from infosec_toolkit.plugins.document.plugin import DocumentPlugin

    original = tmp_path / "original.docx"
    carrier = tmp_path / "with-object.docx"
    document = Document()
    document.add_paragraph("Document with a package object indicator.")
    document.save(original)

    with zipfile.ZipFile(original, "r") as source, zipfile.ZipFile(carrier, "w") as destination:
        for info in source.infolist():
            destination.writestr(info, source.read(info.filename))
        destination.writestr("word/embeddings/oleObject1.bin", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")

    report = build_compact_summary(DocumentPlugin().analyze(carrier))
    assert any(
        severity == "REVIEW" and "embedded Office object" in message
        for severity, message in report["review_points"]
    )


def test_custom_plugin_summary_and_findings_appear_in_compact_report() -> None:
    from infosec_toolkit.core.reporting import build_compact_summary

    report = build_compact_summary({
        "format": "customfmt",
        "file_name": "custom.dat",
        "file_size_bytes": 12,
        "report_summary": [("Plugin status", "Analysed"), ("Records", 3)],
        "review_points": [("REVIEW", "Third-party plugin indicator found.")],
    })
    assert ("Plugin status", "Analysed") in report["summary"]
    assert ("Records", "3") in report["summary"]
    assert ("REVIEW", "Third-party plugin indicator found.") in report["review_points"]


def test_cli_version_option(capsys) -> None:
    from infosec_toolkit.cli import main

    with pytest.raises(SystemExit) as stopped:
        main(["--version"])
    assert stopped.value.code == 0
    assert "1.0.0" in capsys.readouterr().out


def test_image_channel_reports_chi_square_lsb_pair_screening() -> None:
    values = np.tile(np.arange(256, dtype=np.uint8), 100)
    histogram = np.bincount(values, minlength=256).astype(np.int64)
    result = ImagePlugin._lsb_pair_chi_square(histogram)
    assert result["sample_count"] == 25_600
    assert result["degrees_of_freedom"] == 128
    assert result["p_value"] == 1.0


def test_document_metadata_and_whitespace_indicators_are_in_report() -> None:
    from infosec_toolkit.core.reporting import build_compact_summary

    report = build_compact_summary({
        "format": "docx",
        "file_name": "metadata.docx",
        "file_size_bytes": 100,
        "document": {
            "metadata": {"title": "Course notes", "author": "Student"},
            "text_analysis": {
                "character_count": 20,
                "trailing_whitespace_line_count": 2,
                "unusual_whitespace_count": 1,
            },
        },
    })
    assert any(label == "Document metadata" and "Course notes" in value for label, value in report["summary"])
    assert any("trailing spaces or tabs" in message for _, message in report["review_points"])
    assert any("unusual whitespace" in message for _, message in report["review_points"])
