import zipfile

from docx import Document
from docx.shared import Pt
from pypdf import PdfReader, PdfWriter

from infosec_toolkit.core.plugin_manager import PluginManager
from infosec_toolkit.plugins.document.plugin import DocumentPlugin


def make_pdf(path, title="Sample PDF"):
    writer = PdfWriter()
    writer.add_blank_page(width=300, height=300)
    writer.add_metadata({"/Title": title, "/Author": "Test Author"})
    with path.open("wb") as output:
        writer.write(output)


def test_analyze_text_file(tmp_path):
    path = tmp_path / "sample.txt"
    path.write_text("Hello world\nThis is a test.", encoding="utf-8")
    result = DocumentPlugin().analyze(path)

    assert result["format"] == "txt"
    assert result["document"]["encoding"] == "utf-8"
    assert result["document"]["text_analysis"]["word_count"] == 6
    assert result["document"]["text_analysis"]["line_count"] == 2


def test_text_analysis_finds_zero_width_mixed_script_and_whitespace(tmp_path):
    path = tmp_path / "indicators.txt"
    path.write_text("Hello\u200b  world  \nраypal", encoding="utf-8")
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
    assert result["document"]["hidden_text_character_count"] == len("review this")


def test_plugin_manager_discovers_document_formats():
    manager = PluginManager()
    manager.discover_plugins()

    assert manager.get_plugin("txt").name == "Document Plugin"
    assert manager.get_plugin("pdf").name == "Document Plugin"
    assert manager.get_plugin("docx").name == "Document Plugin"


def test_text_detection_does_not_depend_on_filename_extension(tmp_path):
    path = tmp_path / "notes.payload"
    path.write_text("Text content with an unusual extension.", encoding="utf-8")
    result = DocumentPlugin().analyze(path)
    assert result["format"] == "txt"
