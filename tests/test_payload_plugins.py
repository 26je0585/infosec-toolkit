"""Plugin adapter tests; run after apply_plugin_adapters.py has been applied."""

import struct

from docx import Document
from pypdf import PdfWriter

from infosec_toolkit.plugins.audio.plugin import AudioPlugin
from infosec_toolkit.plugins.document.plugin import DocumentPlugin


def make_wav(path, sample_count=5000):
    channels = 1
    bits = 16
    rate = 8000

    width = bits // 8
    align = channels * width

    fmt = struct.pack(
        "<HHIIHH",
        1,
        channels,
        rate,
        rate * align,
        align,
        bits,
    )

    data = bytes([0x80, 0x00]) * sample_count

    chunks = b"fmt " + struct.pack("<I", len(fmt)) + fmt
    chunks += b"data" + struct.pack("<I", len(data)) + data

    body = b"WAVE" + chunks

    path.write_bytes(
        b"RIFF" + struct.pack("<I", len(body)) + body
    )


def test_audio_plugin_embed_extract(tmp_path):
    carrier = tmp_path / "carrier.wav"
    payload = tmp_path / "secret.txt"
    output = tmp_path / "embedded.wav"

    make_wav(carrier)
    payload.write_bytes(b"audio plugin")

    plugin = AudioPlugin()

    plugin.embed(
        carrier,
        payload,
        output,
    )

    recovered = plugin.extract(
        output,
        tmp_path / "recovered",
    )

    assert recovered.read_bytes() == payload.read_bytes()


def test_document_plugin_txt_embed_extract(tmp_path):
    carrier = tmp_path / "carrier.txt"
    payload = tmp_path / "secret.txt"
    output = tmp_path / "embedded.txt"

    carrier.write_text(
        "visible text",
        encoding="utf-8",
    )

    payload.write_bytes(b"text plugin")

    plugin = DocumentPlugin()

    plugin.embed(
        carrier,
        payload,
        output,
    )

    recovered = plugin.extract(
        output,
        tmp_path / "recovered",
    )

    assert recovered.read_bytes() == payload.read_bytes()


def test_document_plugin_docx_embed_extract(tmp_path):
    carrier = tmp_path / "carrier.docx"
    payload = tmp_path / "secret.txt"
    output = tmp_path / "embedded.docx"

    document = Document()
    document.add_paragraph("visible body")
    document.save(carrier)

    payload.write_bytes(b"docx plugin")

    plugin = DocumentPlugin()

    plugin.embed(
        carrier,
        payload,
        output,
    )

    recovered = plugin.extract(
        output,
        tmp_path / "recovered",
    )

    assert recovered.read_bytes() == payload.read_bytes()
    assert Document(output).paragraphs[0].text == "visible body"


def test_document_plugin_pdf_embed_extract(tmp_path):
    carrier = tmp_path / "carrier.pdf"
    payload = tmp_path / "secret.txt"
    output = tmp_path / "embedded.pdf"

    writer = PdfWriter()
    writer.add_blank_page(
        width=100,
        height=100,
    )

    with carrier.open("wb") as file:
        writer.write(file)

    payload.write_bytes(b"pdf plugin")

    plugin = DocumentPlugin()

    plugin.embed(
        carrier,
        payload,
        output,
    )

    recovered = plugin.extract(
        output,
        tmp_path / "recovered",
    )

    assert recovered.read_bytes() == payload.read_bytes()