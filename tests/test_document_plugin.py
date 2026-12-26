import zipfile

from docx import Document
from pypdf import PdfWriter

from infosec_toolkit.core.plugin_manager import PluginManager
from infosec_toolkit.plugins.document.plugin import DocumentPlugin


def make_pdf(path, title="Sample PDF"):
    writer = PdfWriter()
    writer.add_blank_page(width=300, height=300)
    writer.add_metadata(
        {
            "/Title": title,
            "/Author": "Test Author",
        }
    )

    with path.open("wb") as output:
        writer.write(output)


def add_deleted_text_to_docx(path, deleted_text):
    """Add a small tracked-deletion XML element to a test DOCX file."""

    with zipfile.ZipFile(path, "r") as source:
        entries = {
            item.filename: source.read(item.filename)
            for item in source.infolist()
        }

    document_xml = entries["word/document.xml"]

    deleted_element = (
        '<w:del w:id="1" w:author="Test">'
        '<w:r><w:delText xml:space="preserve">'
        f"{deleted_text}"
        "</w:delText></w:r></w:del>"
    ).encode("utf-8")

    closing_body = b"</w:body>"

    if closing_body not in document_xml:
        raise AssertionError("Could not find the DOCX document body.")

    entries["word/document.xml"] = document_xml.replace(
        closing_body,
        deleted_element + closing_body,
        1,
    )

    with zipfile.ZipFile(
        path,
        "w",
        compression=zipfile.ZIP_DEFLATED,
    ) as destination:

        for name, content in entries.items():
            destination.writestr(name, content)


def test_analyze_text_file(tmp_path):
    path = tmp_path / "sample.txt"
    path.write_text(
        "Hello world\nThis is a test.",
        encoding="utf-8",
    )

    result = DocumentPlugin().analyze(path)

    assert result["format"] == "txt"
    assert result["document"]["encoding"] == "utf-8"
    assert result["document"]["text_analysis"]["word_count"] == 6
    assert result["document"]["text_analysis"]["line_count"] == 2


def test_text_analysis_finds_zero_width_mixed_script_and_whitespace(tmp_path):
    path = tmp_path / "indicators.txt"
    path.write_text(
        "Hello\u200b  world  \nраypal",
        encoding="utf-8",
    )

    result = DocumentPlugin().analyze(path)["document"]["text_analysis"]

    assert result["zero_width_character_count"] == 1
    assert result["repeated_ascii_space_extra_count"] == 2
    assert result["trailing_whitespace_line_count"] == 1
    assert result["mixed_script_token_count"] >= 1


def test_analyze_pdf_metadata_and_pages(tmp_path):
    path = tmp_path / "sample.pdf"
    make_pdf(path)

    result = DocumentPlugin().analyze(path)

    assert result["format"] == "pdf"
    assert result["document"]["page_count"] == 1
    assert result["document"]["metadata"]["/Title"] == "Sample PDF"
    assert result["document"]["encrypted"] is False


def test_encrypted_pdf_is_reported_without_content_analysis(tmp_path):
    path = tmp_path / "locked.pdf"

    writer = PdfWriter()
    writer.add_blank_page(width=300, height=300)
    writer.encrypt("test-password")

    with path.open("wb") as output:
        writer.write(output)

    result = DocumentPlugin().analyze(path)

    assert result["document"]["encrypted"] is True
    assert result["document"]["analysis_limited"] is True


def test_docx_metadata_and_structure(tmp_path):
    path = tmp_path / "sample.docx"

    document = Document()
    document.core_properties.title = "DOCX Sample"
    document.add_paragraph("First paragraph")
    document.add_paragraph("Second paragraph")
    document.add_table(rows=1, cols=2)
    document.save(path)

    result = DocumentPlugin().analyze(path)

    assert result["format"] == "docx"
    assert result["document"]["paragraph_count"] == 2
    assert result["document"]["table_count"] == 1
    assert result["document"]["metadata"]["title"] == "DOCX Sample"


def test_docx_detects_hidden_text_run(tmp_path):
    path = tmp_path / "hidden.docx"

    document = Document()
    paragraph = document.add_paragraph()
    run = paragraph.add_run("review this")
    run.font.hidden = True
    document.save(path)

    result = DocumentPlugin().analyze(path)

    assert result["document"]["hidden_run_count"] == 1
    assert (
        result["document"]["hidden_text_character_count"]
        == len("review this")
    )


def test_docx_counts_tracked_deleted_text(tmp_path):
    path = tmp_path / "deleted_text.docx"

    document = Document()
    document.add_paragraph("Visible text")
    document.save(path)

    deleted_text = "removed words"
    add_deleted_text_to_docx(path, deleted_text)

    result = DocumentPlugin().analyze(path)

    assert (
        result["document"]["tracked_deleted_text_character_count"]
        == len(deleted_text)
    )


def test_plugin_manager_discovers_document_formats():
    manager = PluginManager()
    manager.discover_plugins()

    assert manager.get_plugin("txt").name == "Document Plugin"
    assert manager.get_plugin("pdf").name == "Document Plugin"
    assert manager.get_plugin("docx").name == "Document Plugin"


def test_text_detection_does_not_depend_on_filename_extension(tmp_path):
    path = tmp_path / "notes.payload"
    path.write_text(
        "Text content with an unusual extension.",
        encoding="utf-8",
    )

    result = DocumentPlugin().analyze(path)

    assert result["format"] == "txt"

def test_pdf_reports_tiny_text_and_invisible_rendering_mode(tmp_path):
    from pypdf.generic import DecodedStreamObject, NameObject
    path = tmp_path / "tiny-hidden.pdf"
    writer = PdfWriter()
    page = writer.add_blank_page(width=300, height=300)
    content = DecodedStreamObject()
    content.set_data(b"BT /F1 2 Tf 3 Tr (hidden tiny text) Tj 0 Tr ET")
    page[NameObject("/Contents")] = content
    with path.open("wb") as output:
        writer.write(output)
    document = DocumentPlugin().analyze(path)["document"]
    assert document["tiny_text_size_operator_count"] >= 1
    assert document["invisible_text_rendering_mode_count"] >= 1


def test_docx_hidden_text_in_header_is_reported(tmp_path):
    path = tmp_path / "header-hidden.docx"
    document = Document()
    run = document.sections[0].header.paragraphs[0].add_run("secret header")
    run.font.hidden = True
    document.add_paragraph("Visible body")
    document.save(path)
    report = DocumentPlugin().analyze(path)["document"]
    assert report["hidden_run_count"] >= 1
    assert any(name.startswith("word/header") for name in report["hidden_formatting_by_part"])


def test_text_analysis_detects_expanded_confusable_lookalikes(tmp_path):
    path = tmp_path / "confusables.txt"
    path.write_text("paѕѕword ԛuest", encoding="utf-8")
    analysis = DocumentPlugin().analyze(path)["document"]["text_analysis"]
    assert analysis["confusable_lookalike_count"] >= 3
    assert any(item["code_point"] == "U+0455" for item in analysis["confusable_lookalike_examples"])


def test_pdf_javascript_and_embedded_attachment_content_indicators(tmp_path):
    from pypdf.generic import DictionaryObject, NameObject, TextStringObject
    path = tmp_path / "javascript-attachment.pdf"
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    writer.add_attachment("readme.txt", b"ordinary attachment content")
    javascript = DictionaryObject({
        NameObject("/S"): NameObject("/JavaScript"),
        NameObject("/JS"): TextStringObject('app.alert("demo")'),
    })
    writer._root_object.update({NameObject("/OpenAction"): javascript})
    with path.open("wb") as output:
        writer.write(output)
    report = DocumentPlugin().analyze(path)["document"]
    assert report["javascript_present"] is True
    assert report["javascript_action_count"] >= 1
    attachment = next(item for item in report["attachment_details"] if item["name"] == "readme.txt")
    assert attachment["items"][0]["size_bytes"] == len(b"ordinary attachment content")
    assert len(attachment["items"][0]["sha256"]) == 64


def test_docx_white_and_tiny_font_runs_are_reported(tmp_path):
    from docx.shared import Pt, RGBColor
    path = tmp_path / "format-anomalies.docx"
    document = Document()
    run = document.add_paragraph().add_run("review formatting")
    run.font.size = Pt(2)
    run.font.color.rgb = RGBColor(255, 255, 255)
    document.save(path)
    report = DocumentPlugin().analyze(path)["document"]
    assert report["tiny_text_run_count_at_or_below_3pt"] >= 1
    assert report["white_text_run_count"] >= 1
