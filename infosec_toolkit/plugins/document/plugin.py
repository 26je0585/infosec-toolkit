from __future__ import annotations

import zipfile
from tempfile import TemporaryDirectory
import xml.etree.ElementTree as ET
import hashlib
import posixpath
import re
import zlib

from pathlib import Path
from typing import Any

from docx import Document as WordDocument
from pypdf import PdfReader

from ...core.file_detector import FileDetector
from ...core.nested_analysis import MAX_NESTED_IMAGE_BYTES, analyze_nested_image_bytes, looks_like_image_prefix
from ...core.document_payload import DocumentPayloadProcessor
from ...core.plugin_interface import BasePlugin
from ...core.payload_workflow import embed_with_processor, extract_with_processor
from .text_analysis import analyze_text_content


MAX_DOCUMENT_SIZE = 50 * 1024 * 1024
MAX_DOCX_EXPANDED_SIZE = 100 * 1024 * 1024
MAX_DOCX_ENTRIES = 10_000
MAX_PDF_PAGES = 2_000
MAX_PDF_TEXT_CHARACTERS = 1_500_000
MAX_PDF_ATTACHMENT_SIZE = 128 * 1024 * 1024
MAX_PDF_ATTACHMENT_TOTAL = 160 * 1024 * 1024
MAX_PDF_ATTACHMENT_COMPRESSED_SIZE = 128 * 1024 * 1024
MAX_NESTED_IMAGE_TOTAL_BYTES = 32 * 1024 * 1024
MAX_NESTED_IMAGE_COUNT = 32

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
    def _read_text_file(file_path: Path, *, end_offset: int | None = None) -> tuple[str, str]:
        raw_data = file_path.read_bytes()
        if end_offset is not None:
            if end_offset < 0 or end_offset > len(raw_data):
                raise ValueError("Text analysis boundary is outside the file.")
            raw_data = raw_data[:end_offset]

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
        appended_zip = FileDetector.find_appended_zip_bounds(file_path)
        text_end = appended_zip[0] if appended_zip else None
        text, encoding = self._read_text_file(file_path, end_offset=text_end)

        result = {
            "file_name": file_path.name,
            "format": "txt",
            "file_size_bytes": file_path.stat().st_size,
            "document": {
                "encoding": encoding,
                "text_analysis": analyze_text_content(text),
                "appended_zip_detected": appended_zip is not None,
                "appended_zip_start_offset": appended_zip[0] if appended_zip else None,
                "appended_zip_end_offset": appended_zip[1] if appended_zip else None,
            },
        }
        if appended_zip:
            result["notes"] = [
                "A valid ZIP archive is appended after the text content. Text analysis was restricted to the leading text segment; inspect the appended archive separately."
            ]
        return result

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

    @staticmethod
    def _bounded_pdf_attachment(attachment: Any, limit: int) -> tuple[bytes | None, str, int | None]:
        """Decode only small, supported PDF attachment streams within a hard output cap."""
        try:
            stream = attachment._embedded_file
            declared_size = attachment.size
            if declared_size is not None and int(declared_size) > limit:
                return None, "skipped_size_limit", int(declared_size)
            raw = getattr(stream, "_data", None)
            if not isinstance(raw, (bytes, bytearray)):
                return None, "skipped_unavailable_raw_stream", declared_size
            raw = bytes(raw)
            if len(raw) > MAX_PDF_ATTACHMENT_COMPRESSED_SIZE:
                return None, "skipped_compressed_size_limit", declared_size
            filter_value = stream.get("/Filter")
            if filter_value is None:
                decoded = raw
            else:
                filters = list(filter_value) if isinstance(filter_value, (list, tuple)) else [filter_value]
                filter_names = [str(item) for item in filters]
                if len(filter_names) != 1 or filter_names[0] not in {"/FlateDecode", "/Fl"}:
                    return None, "skipped_unsupported_filter", declared_size
                decompressor = zlib.decompressobj()
                decoded = decompressor.decompress(raw, limit + 1)
                if len(decoded) > limit or decompressor.unconsumed_tail:
                    return None, "skipped_size_limit", declared_size
                tail = decompressor.flush()
                if len(decoded) + len(tail) > limit:
                    return None, "skipped_size_limit", declared_size
                decoded += tail
            if len(decoded) > limit:
                return None, "skipped_size_limit", declared_size
            return decoded, "inspected", declared_size
        except Exception as error:
            return None, f"inspection_error:{type(error).__name__}", None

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
        white_text_operator_count = 0
        off_page_text_operator_count = 0
        annotation_text_parts: list[str] = []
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
                # White fill colour and text matrices well outside the page box
                # are review indicators. Content streams can use transforms, so
                # these checks deliberately report candidates rather than verdicts.
                white_text_operator_count += len(re.findall(
                    rb"(?<![\w.])1(?:\.0+)?\s+1(?:\.0+)?\s+1(?:\.0+)?\s+rg\b|(?<![\w.])1(?:\.0+)?\s+g\b",
                    content_bytes,
                ))
                try:
                    left, bottom = float(page.mediabox.left), float(page.mediabox.bottom)
                    right, top = float(page.mediabox.right), float(page.mediabox.top)
                    for matrix_match in re.finditer(
                        rb"([-+]?\d*\.?\d+)\s+([-+]?\d*\.?\d+)\s+([-+]?\d*\.?\d+)\s+([-+]?\d*\.?\d+)\s+([-+]?\d*\.?\d+)\s+([-+]?\d*\.?\d+)\s+Tm\b",
                        content_bytes,
                    ):
                        x, y = float(matrix_match.group(5)), float(matrix_match.group(6))
                        if x < left - 50 or x > right + 50 or y < bottom - 50 or y > top + 50:
                            off_page_text_operator_count += 1
                except (AttributeError, TypeError, ValueError):
                    pass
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
                    annotation_title = str(annotation.get("/T", ""))[:500]
                    annotation_contents = str(annotation.get("/Contents", ""))[:2_000]
                    if annotation_title or annotation_contents:
                        annotation_text_parts.append(annotation_title + " " + annotation_contents)
                    if len(annotation_details) < 500:
                        annotation_details.append({
                            "subtype": subtype,
                            "title": annotation_title,
                            "contents": annotation_contents,
                            "page_number": page_index + 1,
                        })

            except Exception:
                result["notes"].append(
                    "At least one page annotation list could not be fully inspected."
                )

        try:
            attachment_objects = list(reader.attachment_list)
            attachment_names = sorted({str(item.name) for item in attachment_objects})
            attachment_details = []
            total_attachment_bytes = 0
            for attachment_name in attachment_names[:500]:
                matching = [item for item in attachment_objects if str(item.name) == attachment_name]
                item_details = []
                for attachment in matching[:100]:
                    remaining_budget = max(0, MAX_PDF_ATTACHMENT_TOTAL - total_attachment_bytes)
                    per_item_limit = min(MAX_PDF_ATTACHMENT_SIZE, remaining_budget)
                    if per_item_limit <= 0:
                        item_details.append({"status": "skipped_total_size_limit"})
                        continue
                    value, status, declared_size = self._bounded_pdf_attachment(attachment, per_item_limit)
                    details: dict[str, Any] = {
                        "status": status,
                        "declared_size_bytes": declared_size,
                    }
                    if value is not None:
                        total_attachment_bytes += len(value)
                        signatures = []
                        for label, signature in (("IFSPAYLD", b"IFSPAYLD"), ("IFSPENC1", b"IFSPENC1"), ("PDF", b"%PDF-"), ("ZIP", b"PK\x03\x04"), ("PNG", b"\x89PNG\r\n\x1a\n"), ("JPEG", b"\xff\xd8\xff"), ("ELF", b"\x7fELF"), ("MZ", b"MZ")):
                            if value.startswith(signature):
                                signatures.append(label)
                        details.update({
                            "size_bytes": len(value),
                            "sha256": hashlib.sha256(value).hexdigest(),
                            "header_hex": value[:32].hex(" "),
                            "detected_header_types": signatures,
                        })
                        nested_image = analyze_nested_image_bytes(value, attachment_name)
                        if nested_image is not None:
                            details["nested_image_analysis"] = nested_image
                    item_details.append(details)
                attachment_details.append({
                    "name": attachment_name[:500],
                    "item_count": len(matching),
                    "items": item_details,
                })
            if len(attachment_objects) > 500:
                result["notes"].append("PDF attachment listing was truncated at 500 attachments.")
            if any(
                item.get("status", "").startswith("skipped_")
                for attachment in attachment_details for item in attachment["items"]
            ):
                result["notes"].append("Some PDF attachment contents were not decoded because a safety limit or unsupported filter was encountered; names remain available.")
            if any(
                isinstance(item.get("nested_image_analysis"), dict)
                and item["nested_image_analysis"].get("status") == "analysed"
                for attachment in attachment_details for item in attachment["items"]
            ):
                result["notes"].append("Supported image attachments were analysed with the image forensics plugin under an 8 MiB per-image limit.")
        except Exception:
            attachment_names = []
            attachment_details = []
            result["notes"].append("PDF attachment names could not be read safely.")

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
                "text_analysis": analyze_text_content("\n".join(extracted_text_parts + annotation_text_parts)),
                "xmp_metadata_present": xmp_metadata_present,
                "open_action_present": open_action_present,
                "javascript_present": javascript_present,
                "javascript_action_count": javascript_action_count,
                "file_attachment_annotation_count": file_attachment_annotation_count,
                "file_attachment_annotation_names": sorted(set(file_attachment_annotation_names)),
                "invisible_text_rendering_mode_count": invisible_text_rendering_mode_count,
                "tiny_text_size_operator_count": tiny_text_size_operator_count,
                "white_text_operator_count": white_text_operator_count,
                "off_page_text_indicator_count": off_page_text_operator_count,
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
            comments_text_parts: list[str] = []

            if "word/comments.xml" in archive.namelist():
                comments_root = ET.fromstring(archive.read("word/comments.xml"))
                comment_nodes = comments_root.findall(WORD_NS + "comment")
                comments_count = len(comment_nodes)
                for comment in comment_nodes[:500]:
                    comment_text = "".join(node.text or "" for node in comment.iter(WORD_NS + "t"))[:2_000]
                    comments_text_parts.append(comment_text)
                    comment_details.append({
                        "id": comment.attrib.get(WORD_NS + "id", ""),
                        "author": comment.attrib.get(WORD_NS + "author", ""),
                        "date": comment.attrib.get(WORD_NS + "date", ""),
                        "text": comment_text,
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
            text_analysis_by_part: dict[str, Any] = {}
            supplementary_text_parts: list[str] = list(comments_text_parts)
            supplementary_parts = header_parts + footer_parts + style_parts + [
                name for name in entry_names
                if name in {"word/footnotes.xml", "word/endnotes.xml"}
            ]
            for part_name in supplementary_parts:
                try:
                    part_root = ET.fromstring(archive.read(part_name))
                    part_text = "".join(
                        node.text or "" for node in part_root.iter()
                        if node.tag in {WORD_NS + "t", WORD_NS + "delText"}
                    )
                    if part_text:
                        supplementary_text_parts.append(part_text)
                    part_formatting[part_name] = self._xml_formatting_findings(part_root)
                    text_analysis_by_part[part_name] = analyze_text_content(part_text)
                except (ET.ParseError, KeyError, RuntimeError):
                    part_formatting[part_name] = {"inspection_error": True}
                    text_analysis_by_part[part_name] = {"inspection_error": True}
            if comments_text_parts:
                text_analysis_by_part["word/comments.xml"] = analyze_text_content("\n".join(comments_text_parts))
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
            nested_image_analyses: list[dict[str, Any]] = []
            nested_image_bytes = 0
            nested_image_limit_reached = False
            nested_image_skipped = 0
            for item in entries:
                if item.is_dir() or not (item.filename.startswith("word/media/") or item.filename.startswith("word/embeddings/")):
                    continue
                if len(nested_image_analyses) >= MAX_NESTED_IMAGE_COUNT:
                    nested_image_limit_reached = True
                    nested_image_skipped += 1
                    continue
                if item.file_size > MAX_NESTED_IMAGE_BYTES:
                    nested_image_analyses.append({
                        "member": item.filename[:500],
                        "status": "skipped_member_size_limit",
                        "size_bytes": item.file_size,
                        "limit_bytes": MAX_NESTED_IMAGE_BYTES,
                    })
                    continue
                if nested_image_bytes + item.file_size > MAX_NESTED_IMAGE_TOTAL_BYTES:
                    nested_image_analyses.append({
                        "member": item.filename[:500],
                        "status": "skipped_total_size_limit",
                        "size_bytes": item.file_size,
                    })
                    nested_image_limit_reached = True
                    continue
                try:
                    with archive.open(item, "r") as member_stream:
                        prefix = member_stream.read(16)
                        if not looks_like_image_prefix(prefix):
                            continue
                        content = prefix + member_stream.read(MAX_NESTED_IMAGE_BYTES + 1 - len(prefix))
                    if len(content) > MAX_NESTED_IMAGE_BYTES:
                        nested_image_analyses.append({
                            "member": item.filename[:500],
                            "status": "skipped_member_size_limit",
                            "size_bytes": len(content),
                            "limit_bytes": MAX_NESTED_IMAGE_BYTES,
                        })
                        continue
                    nested_image_bytes += len(content)
                    nested_result = analyze_nested_image_bytes(content, item.filename)
                    if nested_result is not None:
                        nested_image_analyses.append(nested_result)
                except (KeyError, RuntimeError, OSError, zipfile.BadZipFile):
                    nested_image_analyses.append({
                        "member": item.filename[:500],
                        "status": "member_read_error",
                    })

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
            # python-docx's underlying ZipFile selects the final EOCD. If a
            # valid ZIP was appended to this DOCX, pass it a bounded temporary
            # copy of the leading DOCX package rather than letting the
            # appended archive replace the document during metadata parsing.
            primary_zip_end = FileDetector.find_zip_logical_end(file_path)
            needs_bounded_copy = (
                primary_zip_end is not None
                and primary_zip_end < file_path.stat().st_size
            )
            if needs_bounded_copy:
                with TemporaryDirectory(prefix="infosec-docx-analysis-") as temporary:
                    normalized_path = Path(temporary) / "source.docx"
                    remaining = primary_zip_end
                    with file_path.open("rb") as source, normalized_path.open("wb") as destination:
                        while remaining:
                            chunk = source.read(min(1024 * 1024, remaining))
                            if not chunk:
                                raise ValueError("DOCX package ended before its ZIP directory.")
                            destination.write(chunk)
                            remaining -= len(chunk)
                    word_document = WordDocument(str(normalized_path))
                    properties = word_document.core_properties
                    metadata = {
                        "title": properties.title or "",
                        "subject": properties.subject or "",
                        "author": properties.author or "",
                        "keywords": properties.keywords or "",
                        "created": properties.created.isoformat() if properties.created else None,
                        "modified": properties.modified.isoformat() if properties.modified else None,
                        "last_modified_by": properties.last_modified_by or "",
                    }
                    python_docx_table_count = len(word_document.tables)
            else:
                word_document = WordDocument(str(file_path))
                properties = word_document.core_properties

                metadata = {
                    "title": properties.title or "",
                    "subject": properties.subject or "",
                    "author": properties.author or "",
                    "keywords": properties.keywords or "",
                    "created": properties.created.isoformat() if properties.created else None,
                    "modified": properties.modified.isoformat() if properties.modified else None,
                    "last_modified_by": properties.last_modified_by or "",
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
                "text_analysis": analyze_text_content("\n".join([combined_text, *supplementary_text_parts])),
                "text_analysis_by_part": text_analysis_by_part,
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
                "nested_image_analyses": nested_image_analyses,
                "nested_image_analysis_limited": nested_image_limit_reached,
                "nested_image_skipped_count": nested_image_skipped,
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
                "Supported images in media/embedding members are analysed under per-image and aggregate byte limits.",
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
        detected_format = FileDetector().detect(Path(carrier_path))
        if detected_format == "txt":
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
        require_encrypted: bool = False,
        output_name: str | None = None,
    ) -> Path:
        detected_format = FileDetector().detect(Path(carrier_path))
        if detected_format == "txt":
            from ...core.text_payload import TextPayloadProcessor
            return extract_with_processor(
                TextPayloadProcessor, carrier_path, output_dir, password,
                require_encrypted=require_encrypted,
                output_name=output_name,
            )
        return extract_with_processor(
            DocumentPayloadProcessor, carrier_path, output_dir, password,
            require_encrypted=require_encrypted,
            output_name=output_name,
        )
