from __future__ import annotations

import zipfile
import xml.etree.ElementTree as ET
import hashlib
import posixpath
import re

from pathlib import Path
from typing import Any

from docx import Document as WordDocument
from pypdf import PdfReader

from ...core.file_detector import FileDetector
from ...core.document_payload import DocumentPayloadProcessor
from ...core.plugin_interface import BasePlugin
from ...core.payload_workflow import embed_with_processor, extract_with_processor
from .text_analysis import analyze_text_content


MAX_DOCUMENT_SIZE = 50 * 1024 * 1024
MAX_DOCX_EXPANDED_SIZE = 100 * 1024 * 1024
MAX_DOCX_ENTRIES = 10_000
MAX_PDF_PAGES = 2_000
MAX_PDF_TEXT_CHARACTERS = 1_500_000

WORD_NS = (
    "{http://schemas.openxmlformats.org/"
    "wordprocessingml/2006/main}"
)

PACKAGE_REL_NS = (
    "{http://schemas.openxmlformats.org/"
    "package/2006/relationships}"
)


class DocumentPlugin(BasePlugin):
    """Read-only first-pass analysis for TXT, PDF and DOCX documents."""

    @property
    def name(self) -> str:
        return "Document Plugin"

    @property
    def supported_formats(self) -> tuple[str, ...]:
        return ("txt", "pdf", "docx")

    @property
    def detection_priority(self) -> int:
        # TXT is the conservative fallback; specific plugins (for example SVG)
        # should win when their content detector also recognizes the file.
        return -100

    def detect_format(self, carrier_path: Path) -> str | None:
        try:
            detected = FileDetector().detect(Path(carrier_path))
        except (OSError, ValueError, FileNotFoundError):
            return None
        return detected if self.supports_format(detected) else None

    def analyze(self, carrier_path: Path) -> dict[str, Any]:
        if not carrier_path.exists():
            raise FileNotFoundError(f"File not found: {carrier_path}")

        if not carrier_path.is_file():
            raise ValueError("The supplied path is not a file.")

        file_size = carrier_path.stat().st_size

        if file_size > MAX_DOCUMENT_SIZE:
            raise ValueError(
                f"Document is larger than "
                f"{MAX_DOCUMENT_SIZE // (1024 * 1024)} MB."
            )

        detected_format = FileDetector().detect(carrier_path)

        if detected_format == "txt":
            return self._analyze_txt(carrier_path)

        if detected_format == "pdf":
            return self._analyze_pdf(carrier_path)

        if detected_format == "docx":
            return self._analyze_docx(carrier_path)

        raise ValueError(
            "Document Plugin supports TXT, PDF and DOCX files."
        )

    @staticmethod
    def _read_text_file(file_path: Path) -> tuple[str, str]:
        raw_data = file_path.read_bytes()

        if raw_data.startswith((b"\xff\xfe", b"\xfe\xff")):
            try:
                return raw_data.decode("utf-16"), "utf-16"
            except UnicodeDecodeError as error:
                raise ValueError(
                    "The text file has invalid UTF-16 encoding."
                ) from error

        try:
            return raw_data.decode("utf-8-sig"), "utf-8"
        except UnicodeDecodeError as error:
            raise ValueError(
                "The text file is not valid UTF-8 or BOM-marked UTF-16."
            ) from error

    def _analyze_txt(self, file_path: Path) -> dict[str, Any]:
        text, encoding = self._read_text_file(file_path)

        return {
            "file_name": file_path.name,
            "format": "txt",
            "file_size_bytes": file_path.stat().st_size,
            "document": {
                "encoding": encoding,
                "text_analysis": analyze_text_content(text),
            },
        }

    @staticmethod
    def _safe_pdf_metadata(reader: PdfReader) -> dict[str, str]:
        metadata_result: dict[str, str] = {}

        metadata = reader.metadata

        if metadata is None:
            return metadata_result

        for key, value in metadata.items():
            if value is not None:
                metadata_result[str(key)] = str(value)[:2_000]

        return metadata_result

    def _analyze_pdf(self, file_path: Path) -> dict[str, Any]:
        try:
            reader = PdfReader(str(file_path), strict=False)
        except Exception as error:
            raise ValueError(
                f"Could not read PDF document: {error}"
            ) from error

        encrypted = bool(reader.is_encrypted)

        result: dict[str, Any] = {
            "file_name": file_path.name,
            "format": "pdf",
            "file_size_bytes": file_path.stat().st_size,
            "document": {
                "encrypted": encrypted,
                "page_count": None,
                "metadata": {},
                "pages_with_text": 0,
                "extracted_text_character_count": 0,
                "annotation_count": 0,
                "text_annotation_count": 0,
                "annotation_types": {},
                "annotation_details": [],
                "form_field_count": 0,
                "attachment_names": [],
                "attachment_details": [],
                "xmp_metadata_present": False,
                "open_action_present": False,
                "javascript_present": False,
                "javascript_action_count": 0,
                "file_attachment_annotation_count": 0,
                "file_attachment_annotation_names": [],
                "invisible_text_rendering_mode_count": 0,
                "tiny_text_size_operator_count": 0,
                "pdf_font_summary": {},
                "pdf_revision_eof_marker_count": 0,
                "pdf_previous_revision_reference_count": 0,
                "analysis_limited": False,
            },
            "notes": [
                "PDF text extraction is not OCR; image-only pages may contain no extractable text.",
                "PDF attachment content is inspected only for bounded sizes, SHA-256 digests and leading file signatures; attachments are not extracted or executed.",
            ],
        }

        if encrypted:
            result["notes"].append(
                "The PDF is encrypted. Content analysis was skipped "
                "because no password was supplied."
            )

            result["document"]["analysis_limited"] = True
            return result

        result["document"]["metadata"] = self._safe_pdf_metadata(reader)

        page_count = len(reader.pages)
        result["document"]["page_count"] = page_count

        if page_count > MAX_PDF_PAGES:
            raise ValueError(
                f"PDF has more than the supported limit "
                f"of {MAX_PDF_PAGES} pages."
            )

        total_text_characters = 0
        pages_with_text = 0
        annotation_count = 0
        text_annotation_count = 0
        extracted_text_parts: list[str] = []
        annotation_types: dict[str, int] = {}
        annotation_details: list[dict[str, Any]] = []
        page_summaries: list[dict[str, Any]] = []
        invisible_text_rendering_mode_count = 0
        tiny_text_size_operator_count = 0
        pdf_fonts: dict[str, int] = {}
        unembedded_pdf_fonts: list[str] = []
        file_attachment_annotation_count = 0
        file_attachment_annotation_names: list[str] = []

        for page_index, page in enumerate(reader.pages):

            if total_text_characters >= MAX_PDF_TEXT_CHARACTERS:
                result["document"]["analysis_limited"] = True
                break

            try:
                page_text = page.extract_text() or ""
            except Exception:
                page_text = ""
                result["notes"].append(
                    "At least one page produced an extraction error and was skipped."
                )

            remaining = (
                MAX_PDF_TEXT_CHARACTERS - total_text_characters
            )

            page_text = page_text[:remaining]
            total_text_characters += len(page_text)
            extracted_text_parts.append(page_text)

            if page_text.strip():
                pages_with_text += 1

            page_annotation_count = 0
            page_image_count = 0
            try:
                content_object = page.get_contents()
                content_bytes = content_object.get_data() if content_object is not None else b""
                invisible_text_rendering_mode_count += len(re.findall(rb"(?<!\S)3\s+Tr\b", content_bytes))
                tiny_text_size_operator_count += sum(
                    1 for match in re.findall(rb"/[^\s/]+\s+([0-9]+(?:\.[0-9]+)?)\s+Tf\b", content_bytes)
                    if float(match) <= 3.0
                )
                resources_for_fonts = page.get("/Resources")
                resources_for_fonts = resources_for_fonts.get_object() if resources_for_fonts is not None else {}
                fonts = resources_for_fonts.get("/Font", {})
                fonts = fonts.get_object() if hasattr(fonts, "get_object") else fonts
                if hasattr(fonts, "items"):
                    for font_ref in fonts.values():
                        font = font_ref.get_object() if hasattr(font_ref, "get_object") else font_ref
                        font_name = str(font.get("/BaseFont", "/Unknown"))
                        pdf_fonts[font_name] = pdf_fonts.get(font_name, 0) + 1
                        descriptor = font.get("/FontDescriptor")
                        if descriptor is not None:
                            descriptor = descriptor.get_object() if hasattr(descriptor, "get_object") else descriptor
                            if not any(key in descriptor for key in ("/FontFile", "/FontFile2", "/FontFile3")):
                                if font_name not in unembedded_pdf_fonts:
                                    unembedded_pdf_fonts.append(font_name)
            except Exception:
                result["notes"].append("At least one page content stream or font resource could not be fully inspected.")
            try:
                annotations = page.get("/Annots", []) or []
                page_annotation_count = len(annotations)
                resources = page.get("/Resources")
                resources = resources.get_object() if resources is not None else {}
                xobjects = resources.get("/XObject", {})
                xobjects = xobjects.get_object() if hasattr(xobjects, "get_object") else xobjects
                if hasattr(xobjects, "items"):
                    for _name, xobject_ref in xobjects.items():
                        xobject = xobject_ref.get_object() if hasattr(xobject_ref, "get_object") else xobject_ref
                        if str(xobject.get("/Subtype", "")) == "/Image":
                            page_image_count += 1
                page_summaries.append({
                    "page_number": page_index + 1,
                    "text_character_count": len(page_text),
                    "contains_extractable_text": bool(page_text.strip()),
                    "annotation_count": page_annotation_count,
                    "image_xobject_count": page_image_count,
                })

                for annotation_reference in annotations:
                    annotation = annotation_reference.get_object()
                    annotation_count += 1
                    subtype = str(annotation.get("/Subtype", "/Unknown"))
                    annotation_types[subtype] = annotation_types.get(subtype, 0) + 1
                    if subtype == "/Text":
                        text_annotation_count += 1
                    if subtype == "/FileAttachment":
                        file_attachment_annotation_count += 1
                        file_spec = annotation.get("/FS")
                        file_spec = file_spec.get_object() if hasattr(file_spec, "get_object") else file_spec
                        if file_spec:
                            attachment_name = str(file_spec.get("/UF") or file_spec.get("/F") or "(unnamed)")
                            file_attachment_annotation_names.append(attachment_name[:500])
                    if len(annotation_details) < 500:
                        annotation_details.append({
                            "subtype": subtype,
                            "title": str(annotation.get("/T", ""))[:500],
                            "contents": str(annotation.get("/Contents", ""))[:2_000],
                            "page_number": page_index + 1,
                        })

            except Exception:
                result["notes"].append(
                    "At least one page annotation list could not be fully inspected."
                )

        try:
            attachments = reader.attachments
            attachment_names = sorted(str(name) for name in attachments.keys())
            attachment_details = []
            for attachment_name in attachment_names:
                attachment_values = attachments.get(attachment_name, [])
                if not isinstance(attachment_values, list):
                    attachment_values = [attachment_values]
                item_details = []
                for value in attachment_values[:100]:
                    if isinstance(value, bytes):
                        signatures = []
                        for label, signature in (("PDF", b"%PDF-"), ("ZIP", b"PK\x03\x04"), ("PNG", b"\x89PNG\r\n\x1a\n"), ("JPEG", b"\xff\xd8\xff"), ("ELF", b"\x7fELF")):
                            if value.startswith(signature):
                                signatures.append(label)
                        item_details.append({
                            "size_bytes": len(value),
                            "sha256": hashlib.sha256(value).hexdigest(),
                            "header_hex": value[:32].hex(" "),
                            "detected_header_types": signatures,
                        })
                attachment_details.append({
                    "name": attachment_name,
                    "item_count": len(attachment_values),
                    "items": item_details,
                    "sizes_bytes": [len(value) for value in attachment_values if isinstance(value, bytes)],
                })
        except Exception:
            attachment_names = []
            attachment_details = []
            result["notes"].append(
                "PDF attachment names could not be read."
            )

        try:
            fields = reader.get_fields() or {}
            form_field_count = len(fields)
            form_field_names = sorted(str(name) for name in fields.keys())
        except Exception:
            form_field_count = 0
            form_field_names = []
            result["notes"].append(
                "PDF form fields could not be inspected."
            )

        try:
            xmp_metadata_present = reader.xmp_metadata is not None
        except Exception:
            xmp_metadata_present = False

        try:
            root = reader.trailer.get("/Root")
            root_object = root.get_object() if root is not None else {}
            open_action_present = "/OpenAction" in root_object
            names_object = root_object.get("/Names")
            names_object = names_object.get_object() if hasattr(names_object, "get_object") else names_object
            javascript_present = bool(names_object and names_object.get("/JavaScript"))
            javascript_action_count = 0
            if names_object and names_object.get("/JavaScript"):
                javascript_action_count += 1
            open_action = root_object.get("/OpenAction")
            open_action = open_action.get_object() if hasattr(open_action, "get_object") else open_action
            if hasattr(open_action, "get") and str(open_action.get("/S", "")) == "/JavaScript":
                javascript_action_count += 1
                javascript_present = True
            additional_actions = root_object.get("/AA")
            if additional_actions is not None:
                additional_actions = additional_actions.get_object() if hasattr(additional_actions, "get_object") else additional_actions
                if hasattr(additional_actions, "values"):
                    for action_ref in additional_actions.values():
                        action = action_ref.get_object() if hasattr(action_ref, "get_object") else action_ref
                        if hasattr(action, "get") and str(action.get("/S", "")) == "/JavaScript":
                            javascript_action_count += 1
                            javascript_present = True
        except Exception:
            open_action_present = False
            javascript_present = False
            javascript_action_count = 0

        try:
            raw_pdf = file_path.read_bytes()
            revision_eof_marker_count = min(raw_pdf.count(b"%%EOF"), 1000)
            previous_revision_reference_count = min(len(re.findall(rb"/Prev\s+[0-9]+", raw_pdf)), 1000)
        except OSError:
            revision_eof_marker_count = 0
            previous_revision_reference_count = 0

        result["document"].update(
            {
                "pages_with_text": pages_with_text,
                "page_summaries": page_summaries,
                "extracted_text_character_count": total_text_characters,
                "annotation_count": annotation_count,
                "text_annotation_count": text_annotation_count,
                "form_field_count": form_field_count,
                "form_field_names": form_field_names,
                "attachment_names": attachment_names,
                "attachment_details": attachment_details,
                "annotation_types": annotation_types,
                "annotation_details": annotation_details,
                "text_analysis": analyze_text_content("\n".join(extracted_text_parts)),
                "xmp_metadata_present": xmp_metadata_present,
                "open_action_present": open_action_present,
                "javascript_present": javascript_present,
                "javascript_action_count": javascript_action_count,
                "file_attachment_annotation_count": file_attachment_annotation_count,
                "file_attachment_annotation_names": sorted(set(file_attachment_annotation_names)),
                "invisible_text_rendering_mode_count": invisible_text_rendering_mode_count,
                "tiny_text_size_operator_count": tiny_text_size_operator_count,
                "pdf_font_summary": {
                    "font_resource_counts": pdf_fonts,
                    "unembedded_font_names": sorted(unembedded_pdf_fonts),
                },
                "pdf_revision_eof_marker_count": revision_eof_marker_count,
                "pdf_previous_revision_reference_count": previous_revision_reference_count,
            }
        )

        if result["document"]["analysis_limited"]:
            result["notes"].append(
                f"Text inspection stopped at "
                f"{MAX_PDF_TEXT_CHARACTERS} characters."
            )

        return result

    @staticmethod
    def _validate_docx_package(
        file_path: Path,
    ) -> tuple[zipfile.ZipFile, list[zipfile.ZipInfo], Any]:
        """Open and validate a DOCX while returning its owning context manager."""
        archive_context = FileDetector.open_zip_package(file_path)
        try:
            archive = archive_context.__enter__()
        except (zipfile.BadZipFile, OSError) as error:
            raise ValueError(
                "The DOCX file is not a readable ZIP package."
            ) from error

        try:
            entries = archive.infolist()
            if len(entries) > MAX_DOCX_ENTRIES:
                raise ValueError("DOCX package contains too many ZIP entries.")

            expanded_total = sum(item.file_size for item in entries)
            if expanded_total > MAX_DOCX_EXPANDED_SIZE:
                raise ValueError("DOCX expanded content exceeds the safety limit.")

            for item in entries:
                if item.file_size > 1_000_000 and item.compress_size > 0:
                    if item.file_size / item.compress_size > 250:
                        raise ValueError("DOCX contains an unusually compressed entry.")

            names = {item.filename for item in entries}
            required = {"[Content_Types].xml", "word/document.xml"}
            if not required.issubset(names):
                raise ValueError("The ZIP file does not have the required DOCX structure.")

            content_types_root = ET.fromstring(archive.read("[Content_Types].xml"))
            main_document_type_found = any(
                element.attrib.get("PartName") == "/word/document.xml"
                and element.attrib.get("ContentType", "").endswith(
                    "wordprocessingml.document.main+xml"
                )
                for element in content_types_root
            )
            if not main_document_type_found:
                raise ValueError("The file is not a valid DOCX document package.")
            return archive, entries, archive_context
        except Exception:
            archive_context.__exit__(*__import__("sys").exc_info())
            raise

    @staticmethod
    def _xml_text_length(
        element: ET.Element,
        text_element_name: str = "t",
    ) -> int:
        """Count text nodes using the requested Word XML element name."""

        return sum(
            len(node.text or "")
            for node in element.iter(WORD_NS + text_element_name)
        )

    @staticmethod
    def _is_xml_true(element: ET.Element | None) -> bool:
        if element is None:
            return False

        value = element.attrib.get(WORD_NS + "val", "1").lower()

        return value not in {"0", "false", "off", "no"}

    @classmethod
    def _xml_formatting_findings(cls, root: ET.Element) -> dict[str, Any]:
        hidden_runs = 0
        hidden_characters = 0
        white_text_runs = 0
        tiny_text_runs = 0
        font_names: dict[str, int] = {}
        for run in root.findall(".//" + WORD_NS + "r"):
            properties = run.find(WORD_NS + "rPr")
            if properties is None:
                continue
            hidden = cls._is_xml_true(properties.find(WORD_NS + "vanish")) or cls._is_xml_true(properties.find(WORD_NS + "specVanish"))
            if hidden:
                hidden_runs += 1
                hidden_characters += cls._xml_text_length(run)
            color = properties.find(WORD_NS + "color")
            if color is not None and color.attrib.get(WORD_NS + "val", "").lower() in {"ffffff", "fff"}:
                white_text_runs += 1
            size = properties.find(WORD_NS + "sz")
            if size is not None:
                try:
                    if int(size.attrib.get(WORD_NS + "val", "0")) <= 6:
                        tiny_text_runs += 1
                except ValueError:
                    pass
            fonts = properties.find(WORD_NS + "rFonts")
            if fonts is not None:
                font_name = fonts.attrib.get(WORD_NS + "ascii") or fonts.attrib.get(WORD_NS + "hAnsi")
                if font_name:
                    font_names[font_name] = font_names.get(font_name, 0) + 1
        return {
            "hidden_run_count": hidden_runs,
            "hidden_text_character_count": hidden_characters,
            "white_text_run_count": white_text_runs,
            "tiny_text_run_count_at_or_below_3pt": tiny_text_runs,
            "font_name_counts": font_names,
        }

    def _analyze_docx(self, file_path: Path) -> dict[str, Any]:
        archive, entries, archive_context = self._validate_docx_package(file_path)

        try:
            document_xml = ET.fromstring(
                archive.read("word/document.xml")
            )

            all_paragraphs = document_xml.findall(
                ".//" + WORD_NS + "p"
            )

            document_body = document_xml.find(WORD_NS + "body")

            top_level_paragraphs = (
                document_body.findall(WORD_NS + "p")
                if document_body is not None
                else all_paragraphs
            )

            paragraph_texts: list[str] = []

            for paragraph in all_paragraphs:
                paragraph_texts.append(
                    "".join(
                        node.text or ""
                        for node in paragraph.iter(WORD_NS + "t")
                    )
                )

            combined_text = "\n".join(paragraph_texts)

            hidden_run_count = 0
            hidden_character_count = 0

            for run in document_xml.findall(".//" + WORD_NS + "r"):

                properties = run.find(WORD_NS + "rPr")

                if properties is None:
                    continue

                hidden = self._is_xml_true(
                    properties.find(WORD_NS + "vanish")
                )

                hidden_special = self._is_xml_true(
                    properties.find(WORD_NS + "specVanish")
                )

                if hidden or hidden_special:
                    hidden_run_count += 1
                    hidden_character_count += self._xml_text_length(run)

            inserted_text_count = 0
            deleted_text_count = 0

            for insertion in document_xml.findall(
                ".//" + WORD_NS + "ins"
            ):
                inserted_text_count += self._xml_text_length(
                    insertion,
                    "t",
                )

            for deletion in document_xml.findall(
                ".//" + WORD_NS + "del"
            ):
                # Word stores deleted text in w:delText, not w:t.
                deleted_text_count += self._xml_text_length(
                    deletion,
                    "delText",
                )

            table_count = len(document_xml.findall(".//" + WORD_NS + "tbl"))
            hyperlink_count = len(document_xml.findall(".//" + WORD_NS + "hyperlink"))
            bookmark_start_count = len(document_xml.findall(".//" + WORD_NS + "bookmarkStart"))
            simple_field_count = len(document_xml.findall(".//" + WORD_NS + "fldSimple"))
            section_count = len(document_xml.findall(".//" + WORD_NS + "sectPr"))

            comments_count = 0
            comment_details: list[dict[str, Any]] = []

            if "word/comments.xml" in archive.namelist():
                comments_root = ET.fromstring(archive.read("word/comments.xml"))
                comment_nodes = comments_root.findall(WORD_NS + "comment")
                comments_count = len(comment_nodes)
                for comment in comment_nodes[:500]:
                    comment_details.append({
                        "id": comment.attrib.get(WORD_NS + "id", ""),
                        "author": comment.attrib.get(WORD_NS + "author", ""),
                        "date": comment.attrib.get(WORD_NS + "date", ""),
                        "text": "".join(node.text or "" for node in comment.iter(WORD_NS + "t"))[:2_000],
                    })

            body_formatting = self._xml_formatting_findings(document_xml)
            font_counts: dict[str, int] = {}
            font_size_counts: dict[str, int] = {}
            bold_run_count = 0
            italic_run_count = 0
            underline_run_count = 0
            for run in document_xml.findall(".//" + WORD_NS + "r"):
                properties = run.find(WORD_NS + "rPr")
                if properties is None:
                    continue
                fonts = properties.find(WORD_NS + "rFonts")
                if fonts is not None:
                    font_name = fonts.attrib.get(WORD_NS + "ascii") or fonts.attrib.get(WORD_NS + "hAnsi") or "(theme/default)"
                    font_counts[font_name] = font_counts.get(font_name, 0) + 1
                size = properties.find(WORD_NS + "sz")
                if size is not None:
                    size_value = size.attrib.get(WORD_NS + "val", "unknown")
                    font_size_counts[size_value] = font_size_counts.get(size_value, 0) + 1
                bold_run_count += int(self._is_xml_true(properties.find(WORD_NS + "b")))
                italic_run_count += int(self._is_xml_true(properties.find(WORD_NS + "i")))
                underline_run_count += int(self._is_xml_true(properties.find(WORD_NS + "u")))

            entry_names = [item.filename for item in entries]

            embedded_objects = sorted(
                name
                for name in entry_names
                if name.startswith("word/embeddings/")
            )
            header_parts = sorted(name for name in entry_names if name.startswith("word/header") and name.endswith(".xml"))
            footer_parts = sorted(name for name in entry_names if name.startswith("word/footer") and name.endswith(".xml"))
            custom_xml_parts = sorted(name for name in entry_names if name.startswith("customXml/"))
            style_parts = sorted(name for name in entry_names if name == "word/styles.xml")
            part_formatting: dict[str, Any] = {}
            for part_name in header_parts + footer_parts + style_parts + [name for name in entry_names if name in {"word/footnotes.xml", "word/endnotes.xml"}]:
                try:
                    part_root = ET.fromstring(archive.read(part_name))
                    part_formatting[part_name] = self._xml_formatting_findings(part_root)
                except (ET.ParseError, KeyError, RuntimeError):
                    part_formatting[part_name] = {"inspection_error": True}
            extra_hidden_runs = sum(item.get("hidden_run_count", 0) for item in part_formatting.values())
            extra_hidden_characters = sum(item.get("hidden_text_character_count", 0) for item in part_formatting.values())
            white_text_run_count = sum(item.get("white_text_run_count", 0) for item in part_formatting.values())
            tiny_text_run_count = sum(item.get("tiny_text_run_count_at_or_below_3pt", 0) for item in part_formatting.values())
            style_count = 0
            if style_parts:
                styles_root = ET.fromstring(archive.read(style_parts[0]))
                style_count = len(styles_root.findall(WORD_NS + "style"))
            note_parts = sorted(name for name in entry_names if name in {"word/footnotes.xml", "word/endnotes.xml"})

            image_count = sum(
                1
                for name in entry_names
                if name.startswith("word/media/")
            )

            external_relationship_count = 0
            referenced_parts = {"[Content_Types].xml", "_rels/.rels", "word/document.xml", "docProps/core.xml", "docProps/app.xml"}
            for name in entry_names:

                if not name.endswith(".rels"):
                    continue

                try:
                    relationships_root = ET.fromstring(
                        archive.read(name)
                    )
                except ET.ParseError:
                    continue

                for relation in relationships_root.findall(PACKAGE_REL_NS + "Relationship"):
                    target = relation.attrib.get("Target", "")
                    if relation.attrib.get("TargetMode", "").lower() == "external":
                        external_relationship_count += 1
                    elif target:
                        if name == "_rels/.rels":
                            base = ""
                        elif "/_rels/" in name:
                            base = name.split("/_rels/", 1)[0] + "/"
                        else:
                            base = ""
                        resolved = posixpath.normpath(posixpath.join(base, target.lstrip("/")))
                        referenced_parts.add(resolved)
            unreferenced_package_members = sorted(
                name for name in entry_names
                if name not in referenced_parts and not name.endswith("/")
            )
            suspicious_member_names = sorted(
                name for name in entry_names
                if name.startswith(("/", "\\")) or "../" in name or "\x00" in name or ":" in name
            )
            zip_integrity_error = archive.testzip()

        except (
            ET.ParseError,
            KeyError,
            RuntimeError,
        ) as error:

            raise ValueError(
                f"Could not inspect DOCX XML structures: {error}"
            ) from error

        finally:
            archive_context.__exit__(None, None, None)

        try:
            word_document = WordDocument(str(file_path))
            properties = word_document.core_properties

            metadata = {
                "title": properties.title or "",
                "subject": properties.subject or "",
                "author": properties.author or "",
                "keywords": properties.keywords or "",
                "created": (
                    properties.created.isoformat()
                    if properties.created else None
                ),
                "modified": (
                    properties.modified.isoformat()
                    if properties.modified else None
                ),
                "last_modified_by": (
                    properties.last_modified_by or ""
                ),
            }

            python_docx_table_count = len(word_document.tables)

        except Exception as error:
            raise ValueError(
                f"Could not read DOCX document properties: {error}"
            ) from error

        return {
            "file_name": file_path.name,
            "format": "docx",
            "file_size_bytes": file_path.stat().st_size,
            "document": {
                "paragraph_count": len(top_level_paragraphs),
                "table_count": max(
                    table_count,
                    python_docx_table_count,
                ),
                "text_analysis": analyze_text_content(combined_text),
                "hidden_run_count": hidden_run_count + extra_hidden_runs,
                "hidden_text_character_count": hidden_character_count + extra_hidden_characters,
                "hidden_formatting_by_part": part_formatting,
                "white_text_run_count": white_text_run_count + body_formatting["white_text_run_count"],
                "tiny_text_run_count_at_or_below_3pt": tiny_text_run_count + body_formatting["tiny_text_run_count_at_or_below_3pt"],
                "style_count": style_count,
                "rare_font_name_candidates": sorted(name for name, count in font_counts.items() if count == 1 and sum(font_counts.values()) >= 10),
                "tracked_inserted_text_character_count": inserted_text_count,
                "tracked_deleted_text_character_count": deleted_text_count,
                "hyperlink_count": hyperlink_count,
                "bookmark_start_count": bookmark_start_count,
                "simple_field_count": simple_field_count,
                "section_count": section_count,
                "header_parts": header_parts,
                "footer_parts": footer_parts,
                "custom_xml_parts": custom_xml_parts,
                "footnote_and_endnote_parts": note_parts,
                "comment_count": comments_count,
                "comments": comment_details,
                "font_run_summary": {
                    "font_name_run_counts": font_counts,
                    "font_size_half_points_run_counts": font_size_counts,
                    "bold_run_count": bold_run_count,
                    "italic_run_count": italic_run_count,
                    "underline_run_count": underline_run_count,
                },
                "embedded_object_names": embedded_objects,
                "image_count": image_count,
                "external_relationship_count": external_relationship_count,
                "zip_member_count": len(entries),
                "zip_members": [
                    {"name": item.filename, "size_bytes": item.file_size, "compressed_size_bytes": item.compress_size, "crc32": f"{item.CRC:08x}", "modified": item.date_time}
                    for item in entries[:1000]
                ],
                "unreferenced_package_members": unreferenced_package_members[:500],
                "suspicious_zip_member_names": suspicious_member_names[:500],
                "zip_integrity_error_member": zip_integrity_error,
                "metadata": metadata,
            },
            "notes": [
                "DOCX inspection reads document structure and metadata; it does not execute embedded objects.",
                "An indicator such as hidden formatting or an external relationship is not proof of malicious content.",
            ],
        }

    def embed(
        self,
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
        password: str | None = None,
    ) -> Path:
        suffix = Path(carrier_path).suffix.lower()
        if suffix == ".txt":
            from ...core.text_payload import TextPayloadProcessor
            return embed_with_processor(
                TextPayloadProcessor, carrier_path, payload_path, output_path, password
            )
        return embed_with_processor(
            DocumentPayloadProcessor, carrier_path, payload_path, output_path, password
        )

    def extract(
        self,
        carrier_path: Path,
        output_dir: Path,
        password: str | None = None,
    ) -> Path:
        suffix = Path(carrier_path).suffix.lower()
        if suffix == ".txt":
            from ...core.text_payload import TextPayloadProcessor
            return extract_with_processor(
                TextPayloadProcessor, carrier_path, output_dir, password
            )
        return extract_with_processor(
            DocumentPayloadProcessor, carrier_path, output_dir, password
        )
