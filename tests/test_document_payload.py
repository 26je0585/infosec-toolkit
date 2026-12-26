import zipfile

from docx import Document
from pypdf import PdfReader, PdfWriter
import pytest

from infosec_toolkit.core.document_payload import DocumentPayloadProcessor


def make_docx(path):
    document = Document()

    document.add_heading(
        "A document for testing",
        level=1,
    )

    document.add_paragraph(
        "Visible document contents remain the same."
    )

    document.save(path)


def make_pdf(path):
    writer = PdfWriter()
    writer.add_blank_page(
        width=200,
        height=200,
    )

    with path.open("wb") as output:
        writer.write(output)


def test_docx_round_trip_and_remains_readable(tmp_path):
    carrier = tmp_path / "carrier.docx"
    payload = tmp_path / "hidden.txt"
    embedded = tmp_path / "embedded.docx"

    make_docx(carrier)

    payload.write_bytes(b"DOCX payload")
    original = carrier.read_bytes()

    DocumentPayloadProcessor.embed_docx(
        carrier,
        payload,
        embedded,
    )

    recovered = DocumentPayloadProcessor.extract_docx(
        embedded,
        tmp_path / "recovered",
    )

    assert recovered.read_bytes() == payload.read_bytes()
    assert carrier.read_bytes() == original
    assert Document(embedded).paragraphs[0].text == "A document for testing"


def test_pdf_round_trip_using_embedded_attachment(tmp_path):
    carrier = tmp_path / "carrier.pdf"
    payload = tmp_path / "secret.txt"
    embedded = tmp_path / "embedded.pdf"

    make_pdf(carrier)

    payload.write_bytes(b"PDF attachment payload")

    DocumentPayloadProcessor.embed_pdf(
        carrier,
        payload,
        embedded,
    )

    reader = PdfReader(embedded)

    assert (
        DocumentPayloadProcessor.PDF_ATTACHMENT_NAME
        in reader.attachments
    )

    recovered = DocumentPayloadProcessor.extract_pdf(
        embedded,
        tmp_path / "recovered",
    )

    assert recovered.read_bytes() == payload.read_bytes()


def test_pdf_rejects_encrypted_document(tmp_path):
    carrier = tmp_path / "encrypted.pdf"

    writer = PdfWriter()
    writer.add_blank_page(
        width=100,
        height=100,
    )

    writer.encrypt("test-only")

    with carrier.open("wb") as output:
        writer.write(output)

    with pytest.raises(
        ValueError,
        match="Encrypted PDFs",
    ):
        DocumentPayloadProcessor.extract_pdf(
            carrier,
            tmp_path / "recovered",
        )


def test_docx_without_payload_is_rejected(tmp_path):
    carrier = tmp_path / "ordinary.docx"

    make_docx(carrier)

    with pytest.raises(
        ValueError,
        match="No unique",
    ):
        DocumentPayloadProcessor.extract_docx(
            carrier,
            tmp_path / "recovered",
        )

def test_docx_stores_highly_compressible_payload_without_breaking_extraction(tmp_path):
    carrier = tmp_path / "carrier.docx"
    payload = tmp_path / "large-zero-payload.bin"
    embedded = tmp_path / "embedded.docx"
    make_docx(carrier)
    payload.write_bytes(b"\x00" * 200_000)

    DocumentPayloadProcessor.embed_docx(carrier, payload, embedded)
    recovered = DocumentPayloadProcessor.extract_docx(embedded, tmp_path / "recovered")

    assert recovered.read_bytes() == payload.read_bytes()
    with zipfile.ZipFile(embedded) as archive:
        assert archive.getinfo(DocumentPayloadProcessor.DOCX_MEMBER_NAME).compress_type == zipfile.ZIP_STORED
