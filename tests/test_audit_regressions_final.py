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
    _append_valid_zip(carrier)

    analysis = ImagePlugin().analyze(carrier)
    analysis["header_analysis"] = HeaderAnalyzer().analyze(carrier, "png")
    summary = build_compact_summary(analysis)

    assert any(level == "REVIEW" and "Appended data detected" in message for level, message in summary["review_points"])
    assert any(level == "REVIEW" and "ZIP local file header" in message for level, message in summary["review_points"])


def test_appended_wav_zip_tail_reaches_compact_report(tmp_path: Path) -> None:
    carrier = tmp_path / "tail.wav"
    _write_wav(carrier)
    _append_valid_zip(carrier)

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


def _append_valid_zip(path: Path) -> bytes:
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("inside/readme.txt", "This is a real appended ZIP archive.")
        archive.writestr("inside/data.bin", bytes(range(64)))
    archive_bytes = buffer.getvalue()
    with path.open("ab") as output:
        output.write(archive_bytes)
    return archive_bytes


def test_valid_appended_zip_does_not_override_leading_carrier_plugin(tmp_path: Path) -> None:
    import shutil
    from infosec_toolkit.core.plugin_manager import PluginManager

    cases: list[tuple[Path, str]] = []

    png = tmp_path / "carrier.png"
    Image.new("RGB", (32, 32), (20, 40, 60)).save(png)
    cases.append((png, "png"))

    bmp = tmp_path / "carrier.bmp"
    Image.new("RGB", (32, 32), (20, 40, 60)).save(bmp)
    cases.append((bmp, "bmp"))

    wav = tmp_path / "carrier.wav"
    _write_wav(wav, frames=2048, channels=1)
    cases.append((wav, "wav"))

    jpeg = tmp_path / "carrier.jpg"
    Image.new("RGB", (32, 32), (20, 40, 60)).save(jpeg, quality=90)
    cases.append((jpeg, "jpeg"))

    mkv_source = Path(__file__).resolve().parents[1] / "samples" / "carriers" / "sample.mkv"
    if mkv_source.exists():
        mkv = tmp_path / "carrier.mkv"
        shutil.copyfile(mkv_source, mkv)
        cases.append((mkv, "mkv"))

    for carrier, expected_format in cases:
        _append_valid_zip(carrier)
        plugin, detected = PluginManager().detect_file(carrier)
        assert detected == expected_format, (carrier.name, plugin.name, detected)


def test_real_appended_zip_is_reported_as_tail_not_selected_as_zip(tmp_path: Path) -> None:
    from infosec_toolkit.core.plugin_manager import PluginManager

    carrier = tmp_path / "carrier.png"
    Image.new("RGB", (24, 24), (10, 20, 30)).save(carrier)
    appended = _append_valid_zip(carrier)

    plugin, detected = PluginManager().detect_file(carrier)
    assert detected == "png"
    assert plugin.name == "Image Plugin"

    analysis = plugin.analyze(carrier)
    analysis["header_analysis"] = HeaderAnalyzer().analyze(carrier, detected)
    summary = build_compact_summary(analysis)
    assert any(
        level == "REVIEW" and "Appended data detected" in message
        for level, message in summary["review_points"]
    )
    assert len(appended) > 22



def test_clean_docx_and_zip_do_not_report_their_own_zip_headers(tmp_path: Path) -> None:
    import zipfile
    from infosec_toolkit.core.reporting import build_compact_summary
    from infosec_toolkit.plugins.document.plugin import DocumentPlugin
    from infosec_toolkit.plugins.archive.plugin import ZipArchivePlugin

    docx_path = tmp_path / "ordinary.docx"
    document = Document()
    document.add_paragraph("A normal document with one paragraph.")
    document.save(docx_path)
    docx_analysis = DocumentPlugin().analyze(docx_path)
    docx_analysis["header_analysis"] = HeaderAnalyzer().analyze(docx_path, "docx")
    docx_summary = build_compact_summary(docx_analysis)
    assert not any("ZIP local file header" in message for _, message in docx_summary["review_points"])

    zip_path = tmp_path / "ordinary.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("readme.txt", "A simple archive.")
    zip_analysis = ZipArchivePlugin().analyze(zip_path)
    zip_analysis["header_analysis"] = HeaderAnalyzer().analyze(zip_path, "zip")
    zip_summary = build_compact_summary(zip_analysis)
    assert not any("ZIP local file header" in message for _, message in zip_summary["review_points"])


def test_random_jpeg_marker_bytes_are_not_reported_as_an_embedded_jpeg(tmp_path: Path) -> None:
    from infosec_toolkit.core.signature_scanner import EmbeddedSignatureScanner

    path = tmp_path / "random.bin"
    path.write_bytes(b"ordinary prefix" + b"\xff\xd8\xff" + bytes(range(64)) * 8)
    result = EmbeddedSignatureScanner.scan(path)
    assert not any(item["signature"] == "JPEG image" for item in result["matches"])


def test_pdf_reader_limits_allow_attachment_streams_above_75_million_bytes(tmp_path: Path) -> None:
    pdf_path = tmp_path / "source.pdf"
    payload = tmp_path / "large-payload.bin"
    embedded = tmp_path / "embedded.pdf"
    writer = PdfWriter()
    writer.add_blank_page(width=72, height=72)
    with pdf_path.open("wb") as stream:
        writer.write(stream)

    # Use deterministic high-entropy bytes so the PDF attachment stream remains
    # above pypdf's historical 75,000,000-byte declared-stream default. A
    # repetitive pattern compresses heavily and does not exercise that limit.
    import hashlib
    import random

    size = 76_000_000
    rng = random.Random(20261227)
    expected_digest = hashlib.sha256()
    with payload.open("wb") as stream:
        remaining = size
        while remaining:
            chunk = rng.randbytes(min(1024 * 1024, remaining))
            stream.write(chunk)
            expected_digest.update(chunk)
            remaining -= len(chunk)

    DocumentPayloadProcessor.embed_pdf(pdf_path, payload, embedded)
    recovered = DocumentPayloadProcessor.extract_pdf(embedded, tmp_path / "recovered-76m")
    assert recovered.stat().st_size == size
    recovered_digest = hashlib.sha256()
    with recovered.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            recovered_digest.update(chunk)
    assert recovered_digest.digest() == expected_digest.digest()


def test_pdf_pypdf_configuration_exposes_our_bounded_attachment_limit() -> None:
    import pypdf
    if not hasattr(pypdf, "apply_configuration") or not hasattr(pypdf, "get_configuration"):
        pytest.skip("Installed pypdf does not expose scoped configuration; project requirement is pypdf 7.4.2+.")

    with DocumentPayloadProcessor._pdf_limits():
        configuration = pypdf.get_configuration()
        expected = DocumentPayloadProcessor.MAX_DOCUMENT_PAYLOAD_SIZE + 4096
        assert configuration.maximum_declared_stream_length >= expected
        assert configuration.embedded_files_maximum_output_length >= expected


def test_zip_image_member_is_analysed_for_toolkit_lsb_payload(tmp_path: Path) -> None:
    import zipfile

    from infosec_toolkit.plugins.archive.plugin import ZipArchivePlugin

    carrier = tmp_path / "ordinary.png"
    payload = tmp_path / "inside.txt"
    stego = tmp_path / "stego.png"
    outer = tmp_path / "bundle.zip"
    Image.new("RGB", (128, 128), (80, 100, 120)).save(carrier)
    payload.write_text("nested steganography marker", encoding="utf-8")
    ImagePayloadProcessor.embed(carrier, payload, stego)
    with zipfile.ZipFile(outer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("assets/renamed.bin", stego.read_bytes())

    analysis = ZipArchivePlugin().analyze(outer)
    nested = analysis["archive"]["nested_image_findings"]
    assert any(item.get("status") == "analysed" and item.get("toolkit_payload_marker_count", 0) > 0 for item in nested)
    summary = build_compact_summary(analysis)
    assert any(level == "REVIEW" and "archive image member" in message for level, message in summary["review_points"])


def test_docx_media_image_is_analysed_for_toolkit_lsb_payload(tmp_path: Path) -> None:
    import zipfile

    from infosec_toolkit.plugins.document.plugin import DocumentPlugin

    carrier = tmp_path / "ordinary.png"
    payload = tmp_path / "inside.txt"
    stego = tmp_path / "stego.png"
    docx_path = tmp_path / "with-image.docx"
    Image.new("RGB", (128, 128), (70, 90, 110)).save(carrier)
    payload.write_text("nested DOCX image marker", encoding="utf-8")
    ImagePayloadProcessor.embed(carrier, payload, stego)

    document = Document()
    document.add_paragraph("A normal document.")
    base_docx = tmp_path / "base.docx"
    document.save(base_docx)
    with zipfile.ZipFile(base_docx, "r") as source, zipfile.ZipFile(docx_path, "w") as destination:
        for item in source.infolist():
            destination.writestr(item, source.read(item.filename))
        destination.writestr("word/media/image99.bin", stego.read_bytes())

    analysis = DocumentPlugin().analyze(docx_path)
    nested = analysis["document"]["nested_image_analyses"]
    assert any(item.get("status") == "analysed" and item.get("toolkit_payload_marker_count", 0) > 0 for item in nested)
    summary = build_compact_summary(analysis)
    assert any(level == "REVIEW" and "embedded image" in message for level, message in summary["review_points"])


def test_report_surfaces_pdf_annotations_and_tiny_docx_text() -> None:
    pdf_summary = build_compact_summary({
        "format": "pdf",
        "document": {
            "annotation_count": 2,
            "annotation_types": {"/Text": 1, "/Highlight": 1},
            "tiny_text_size_operator_count": 1,
        },
    })
    assert any("PDF contains 2 annotation" in message for _, message in pdf_summary["review_points"])
    assert any("tiny-text" in message for level, message in pdf_summary["review_points"] if level == "REVIEW")

    docx_summary = build_compact_summary({
        "format": "docx",
        "document": {"tiny_text_run_count_at_or_below_3pt": 3},
    })
    assert any(level == "REVIEW" and "3 DOCX text run" in message for level, message in docx_summary["review_points"])


def test_report_reads_audio_autocorrelation_from_channel_root() -> None:
    summary = build_compact_summary({
        "format": "wav",
        "signal_analysis": {
            "channels": {
                "channel_1": {
                    "additional_forensics": {
                        "windowed_noise_floor": {"noisy_segments": [{"start_seconds": 2.0, "end_seconds": 3.0}]},
                        "phase_discontinuities": {"possible_reversals": [{"boundary_seconds": 1.0}]},
                    },
                    "autocorrelation": {"echo_evidence": [{"lag_ms": 100.0, "normalized_peak": 0.4, "start_seconds": 0.0, "end_seconds": 1.25}]},
                }
            }
        },
    })
    text = " ".join(message for _, message in summary["review_points"])
    assert "lag 100 ms" in text
    assert "2.00-3.00 s" in text
    assert "phase reversal near 1.00 s" in text


def test_image_v4_uses_individual_channel_positions_and_round_trips(tmp_path: Path) -> None:
    from infosec_toolkit.core.payload_crypto import PayloadCrypto
    from infosec_toolkit.core.payload_codec import PayloadCodec
    from infosec_toolkit.plugins.image.plugin import ImagePlugin

    carrier = tmp_path / "carrier.png"
    payload = tmp_path / "secret.txt"
    embedded = tmp_path / "protected-v4.png"
    password = "correct-horse-battery"
    Image.new("RGB", (256, 256), (73, 101, 129)).save(carrier)
    payload.write_bytes(b"version 4 channel-placement regression" * 12)

    ImagePlugin().embed(carrier, payload, embedded, password=password)
    _, _, rgb_values = ImagePayloadProcessor._load_pixels(embedded)
    preamble = ImagePayloadProcessor._read_lsb_bytes(
        rgb_values, ImagePayloadProcessor.IMAGE_V4_BOOTSTRAP.size
    )
    magic, ciphertext_size, salt, _nonce = ImagePayloadProcessor.IMAGE_V4_BOOTSTRAP.unpack(preamble)
    assert magic == ImagePayloadProcessor.IMAGE_V4_BOOTSTRAP_MAGIC

    hidden_bytes = (
        PayloadCodec.HEADER.size
        + len(PayloadCrypto.WRAPPED_FILENAME.encode("utf-8"))
        + ciphertext_size
    )
    bit_count = hidden_bytes * 8
    position_key = PayloadCrypto.derive_position_key(
        password, salt, PayloadCrypto.IMAGE_VERSION
    )
    available_channels = rgb_values.size - ImagePayloadProcessor.IMAGE_V4_BOOTSTRAP.size * 8
    positions = PayloadCrypto.csprng_sample_channel_positions(
        bit_count, available_channels, position_key
    )
    assert len(positions) == bit_count
    assert len(set(positions.tolist())) == bit_count
    # The selected locations are individual channel bits, not one 8-channel
    # group per byte as used by the legacy v1-v3 image transports.
    assert len(set((positions // 8).tolist())) < bit_count

    recovered = ImagePlugin().extract(
        embedded, tmp_path / "recovered-v4", password=password
    )
    assert recovered.read_bytes() == payload.read_bytes()
    with pytest.raises(ValueError, match="Password is incorrect or image data was modified"):
        ImagePlugin().extract(
            embedded, tmp_path / "wrong-password", password="not-the-right-password"
        )


@pytest.mark.parametrize("version", [1, 2, 3])
def test_previous_image_transport_versions_remain_extractable(tmp_path: Path, version: int) -> None:
    from infosec_toolkit.core.payload_codec import PayloadCodec
    from infosec_toolkit.core.payload_workflow import extract_with_processor

    carrier = tmp_path / f"carrier-v{version}.png"
    payload = tmp_path / f"secret-v{version}.txt"
    encrypted_wrapper = tmp_path / f"{PayloadCrypto.WRAPPED_FILENAME}"
    embedded = tmp_path / f"legacy-protected-v{version}.png"
    password = "correct-horse-battery"
    Image.new("RGB", (256, 256), (60 + version, 90, 120)).save(carrier)
    payload.write_bytes(f"legacy v{version} image envelope".encode("utf-8"))
    package = PayloadCodec.encode(payload.name, payload.read_bytes())
    encrypted_wrapper.write_bytes(PayloadCrypto.encrypt(package, password, version=version))

    ImagePayloadProcessor.embed(
        carrier, encrypted_wrapper, embedded, placement_password=password
    )
    recovered = extract_with_processor(
        ImagePayloadProcessor,
        embedded,
        tmp_path / f"recovered-v{version}",
        password,
        keyed_image_placement=True,
    )
    assert recovered.read_bytes() == payload.read_bytes()


def test_cli_reports_valid_appended_zip_without_plugin_collision(tmp_path: Path, capsys) -> None:
    from infosec_toolkit.cli import main

    carrier = tmp_path / "cli-carrier.png"
    Image.new("RGB", (40, 40), (21, 42, 63)).save(carrier)
    _append_valid_zip(carrier)

    result = main(["analyze", str(carrier), "--no-exiftool"])
    output = capsys.readouterr()

    assert result == 0
    assert "Selected plugin: Image Plugin" in output.out
    assert "Appended data detected" in output.out
    assert "More than one plugin recognized" not in output.err


def test_pdf_attachment_image_is_analysed_for_toolkit_lsb_payload(tmp_path: Path) -> None:
    from infosec_toolkit.plugins.document.plugin import DocumentPlugin

    carrier = tmp_path / "carrier.png"
    payload = tmp_path / "pdf-nested.txt"
    stego = tmp_path / "stego.png"
    pdf_path = tmp_path / "attachment-image.pdf"
    Image.new("RGB", (128, 128), (45, 65, 85)).save(carrier)
    payload.write_text("nested PDF image marker", encoding="utf-8")
    ImagePayloadProcessor.embed(carrier, payload, stego)
    writer = PdfWriter()
    writer.add_blank_page(width=72, height=72)
    writer.add_attachment("image-part.dat", stego.read_bytes())
    with pdf_path.open("wb") as stream:
        writer.write(stream)

    analysis = DocumentPlugin().analyze(pdf_path)
    attachment_items = [
        item
        for attachment in analysis["document"]["attachment_details"]
        for item in attachment["items"]
    ]
    nested = [item["nested_image_analysis"] for item in attachment_items if "nested_image_analysis" in item]
    assert any(item.get("status") == "analysed" and item.get("toolkit_payload_marker_count", 0) > 0 for item in nested)
    summary = build_compact_summary(analysis)
    assert any(level == "REVIEW" and "PDF attachment image" in message for level, message in summary["review_points"])


def test_zip_member_full_scan_detects_embedded_png_beyond_prefix(tmp_path: Path) -> None:
    import io
    import zipfile

    from infosec_toolkit.plugins.archive.plugin import ZipArchivePlugin

    image_bytes = io.BytesIO()
    Image.new("RGB", (20, 20), (15, 25, 35)).save(image_bytes, format="PNG")
    carrier = tmp_path / "embedded-image.zip"
    with zipfile.ZipFile(carrier, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("notes.txt", b"Ordinary text prefix\n" + image_bytes.getvalue() + b"\ntrailing text")

    analysis = ZipArchivePlugin().analyze(carrier)
    findings = analysis["archive"]["embedded_signature_findings"]
    assert any(
        item.get("name") == "notes.txt"
        and any(match.get("signature") == "PNG image" and match.get("offset_bytes", 0) > 0 for match in item.get("matches", []))
        for item in findings
    )
    summary = build_compact_summary(analysis)
    assert any(level == "REVIEW" and "validated embedded file-signature" in message for level, message in summary["review_points"])


def test_docx_with_real_appended_zip_remains_docx_and_round_trips(tmp_path: Path) -> None:
    from infosec_toolkit.core.file_detector import FileDetector
    from infosec_toolkit.core.plugin_manager import PluginManager
    from infosec_toolkit.plugins.document.plugin import DocumentPlugin

    carrier = tmp_path / "word-with-zip-tail.docx"
    payload = tmp_path / "payload.txt"
    embedded = tmp_path / "embedded.docx"
    document = Document()
    document.add_paragraph("The leading ZIP package is a Word document.")
    document.save(carrier)
    appended_bytes = _append_valid_zip(carrier)
    payload.write_text("DOCX survives a valid appended ZIP.", encoding="utf-8")

    assert FileDetector.is_docx_package(carrier)
    plugin, detected = PluginManager().detect_file(carrier)
    assert plugin.name == "Document Plugin"
    assert detected == "docx"
    analysis = DocumentPlugin().analyze(carrier)
    assert analysis["format"] == "docx"
    header = HeaderAnalyzer().analyze(carrier, "docx")
    assert header["appended_data"]["detected"] is True
    assert header["appended_data"]["appended_bytes"] == len(appended_bytes)

    DocumentPayloadProcessor.embed_docx(carrier, payload, embedded)
    recovered = DocumentPayloadProcessor.extract_docx(embedded, tmp_path / "recovered-docx-tail")
    assert recovered.read_text(encoding="utf-8") == payload.read_text(encoding="utf-8")


def test_txt_with_real_appended_zip_keeps_text_analysis_and_reports_tail(tmp_path: Path) -> None:
    from infosec_toolkit.core.file_detector import FileDetector
    from infosec_toolkit.core.plugin_manager import PluginManager
    from infosec_toolkit.plugins.document.plugin import DocumentPlugin

    carrier = tmp_path / "text-with-zip-tail.txt"
    # Write exact bytes so Windows newline translation cannot change the expected count.
    carrier.write_bytes(b"The leading section remains ordinary UTF-8 text.\n")
    appended_bytes = _append_valid_zip(carrier)

    assert FileDetector.find_appended_zip_bounds(carrier) is not None
    plugin, detected = PluginManager().detect_file(carrier)
    assert plugin.name == "Document Plugin"
    assert detected == "txt"
    analysis = DocumentPlugin().analyze(carrier)
    assert analysis["document"]["appended_zip_detected"] is True
    assert analysis["document"]["appended_zip_end_offset"] == carrier.stat().st_size
    assert analysis["document"]["text_analysis"]["character_count"] == len(
        "The leading section remains ordinary UTF-8 text.\n"
    )
    summary = build_compact_summary(analysis)
    assert any(level == "REVIEW" and "ZIP archive is appended" in message for level, message in summary["review_points"])
    assert appended_bytes


def test_pdf_with_real_appended_zip_stays_pdf_and_reports_tail(tmp_path: Path) -> None:
    from infosec_toolkit.core.plugin_manager import PluginManager
    from infosec_toolkit.plugins.document.plugin import DocumentPlugin

    carrier = tmp_path / "pdf-with-zip-tail.pdf"
    writer = PdfWriter()
    writer.add_blank_page(width=72, height=72)
    with carrier.open("wb") as stream:
        writer.write(stream)
    appended_bytes = _append_valid_zip(carrier)

    plugin, detected = PluginManager().detect_file(carrier)
    assert plugin.name == "Document Plugin"
    assert detected == "pdf"
    analysis = DocumentPlugin().analyze(carrier)
    analysis["header_analysis"] = HeaderAnalyzer().analyze(carrier, "pdf")
    summary = build_compact_summary(analysis)
    assert any(level == "REVIEW" and "Appended data detected" in message for level, message in summary["review_points"])
    assert analysis["header_analysis"]["appended_data"]["appended_bytes"] == len(appended_bytes)


def test_zip_carrier_with_second_valid_zip_tail_analyses_leading_archive(tmp_path: Path) -> None:
    import zipfile

    from infosec_toolkit.core.plugin_manager import PluginManager
    from infosec_toolkit.plugins.archive.plugin import ZipArchivePlugin

    carrier = tmp_path / "zip-with-another-zip-tail.zip"
    with zipfile.ZipFile(carrier, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("primary.txt", "This is the leading archive.")
    appended_bytes = _append_valid_zip(carrier)

    plugin, detected = PluginManager().detect_file(carrier)
    assert plugin.name == "ZIP Archive Plugin"
    assert detected == "zip"
    analysis = ZipArchivePlugin().analyze(carrier)
    assert [item["name"] for item in analysis["archive"]["members"]] == ["primary.txt"]
    assert analysis["archive"]["trailing_bytes_after_eocd"] == len(appended_bytes)


def test_nested_archive_depth_limit_is_visible_in_default_report(tmp_path: Path) -> None:
    import io
    import zipfile

    from infosec_toolkit.plugins.archive.plugin import ZipArchivePlugin

    nested_bytes = b"end of nested archive chain"
    for depth in range(6):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr(f"level-{depth + 1}.zip", nested_bytes)
        nested_bytes = buffer.getvalue()

    carrier = tmp_path / "deeply-nested.zip"
    with zipfile.ZipFile(carrier, "w", compression=zipfile.ZIP_STORED) as outer:
        outer.writestr("level-0.zip", nested_bytes)

    analysis = ZipArchivePlugin().analyze(carrier)
    nested_findings = analysis["archive"]["nested_archive_findings"]
    assert any(item.get("status") == "skipped_depth_limit" for item in nested_findings)
    summary = build_compact_summary(analysis)
    assert any(level == "INFO" and "depth" in message.lower() for level, message in summary["review_points"])
