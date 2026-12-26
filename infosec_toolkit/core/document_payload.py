from __future__ import annotations

import zipfile
import zlib
import xml.etree.ElementTree as ET
from contextlib import nullcontext
from pathlib import Path
from typing import Any

from pypdf import PdfReader, PdfWriter

from .payload_codec import PayloadCodec
from .safe_io import exclusive_binary_file
from .file_detector import FileDetector


class DocumentPayloadProcessor:
    """Embed/recover packages in PDF attachments and DOCX package entries.

    PDF: stores one named embedded-file attachment. It can be visible in a
    PDF viewer's attachments panel.

    DOCX: stores one additional unreferenced ZIP member. Word's document body
    is unchanged, but forensic ZIP inspection can find the member.
    """

    PDF_ATTACHMENT_NAME = "InfosecToolkitPayload.ifspayld"
    DOCX_MEMBER_NAME = "_infosec/InfosecToolkitPayload.ifspayld"

    MAX_DOCX_ENTRIES = 10_000
    MAX_DOCX_EXPANDED_SIZE = 250 * 1024 * 1024
    MAX_DOCUMENT_CARRIER_SIZE = 256 * 1024 * 1024
    MAX_DOCUMENT_PAYLOAD_SIZE = 128 * 1024 * 1024

    @classmethod
    def _pdf_limits(cls):
        """Temporarily raise pypdf's declared-stream ceiling within our own cap.

        pypdf 7.x defaults to 75,000,000 bytes for declared stream lengths.
        Our attachment processor has a stricter file/carrier bound of its own,
        and must be able to recover a package it successfully wrote above that
        default. The override is scoped to PDF operations only; it does not
        disable limits globally or permit unbounded decompression.
        """
        try:
            from pypdf import apply_configuration
        except ImportError:
            # Older pypdf releases do not expose per-operation configuration.
            # The package metadata requires the supported API; this fallback
            # keeps imports usable for callers that vendor the processor.
            return nullcontext()

        attachment_limit = cls.MAX_DOCUMENT_PAYLOAD_SIZE + 4096
        return apply_configuration(
            maximum_declared_stream_length=attachment_limit,
            array_based_stream_maximum_output_length=attachment_limit,
            zlib_maximum_output_length=attachment_limit,
            embedded_files_maximum_output_length=attachment_limit,
            stream_decoding_work_maximum_length=attachment_limit * 3,
        )

    @staticmethod
    def _validate_paths(
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
        suffix: str,
    ) -> None:
        if not carrier_path.exists() or not carrier_path.is_file():
            raise FileNotFoundError(
                f"Document carrier file not found: {carrier_path}"
            )

        if not payload_path.exists() or not payload_path.is_file():
            raise FileNotFoundError(
                f"Payload file not found: {payload_path}"
            )
        if carrier_path.stat().st_size > DocumentPayloadProcessor.MAX_DOCUMENT_CARRIER_SIZE:
            raise ValueError("Document carrier exceeds the 256 MB safety limit.")
        PayloadCodec.validate_package_payload_size(payload_path.name, payload_path.stat().st_size)
        if payload_path.stat().st_size > DocumentPayloadProcessor.MAX_DOCUMENT_PAYLOAD_SIZE:
            raise ValueError("PDF/DOCX payload exceeds the 128 MB document payload limit.")

        if output_path.suffix.lower() != suffix:
            raise ValueError(
                f"Output filename must use the {suffix} extension."
            )

        if output_path.resolve() in {
            carrier_path.resolve(),
            payload_path.resolve(),
        }:
            raise ValueError(
                "Output document must not overwrite the carrier or payload."
            )

        if output_path.exists():
            raise FileExistsError(
                f"Output file already exists: {output_path}"
            )

    @staticmethod
    def _build_package(payload_path: Path) -> bytes:
        payload_size = payload_path.stat().st_size
        if payload_size > DocumentPayloadProcessor.MAX_DOCUMENT_PAYLOAD_SIZE:
            raise ValueError("PDF/DOCX payload exceeds the 128 MB document payload limit.")

        PayloadCodec.required_size(
            payload_path.name,
            payload_size,
        )

        return PayloadCodec.encode(
            payload_path.name,
            payload_path.read_bytes(),
        )

    @staticmethod
    def _read_pdf(path: Path) -> PdfReader:
        if Path(path).stat().st_size > DocumentPayloadProcessor.MAX_DOCUMENT_CARRIER_SIZE:
            raise ValueError("PDF carrier exceeds the 256 MB safety limit.")
        try:
            with DocumentPayloadProcessor._pdf_limits():
                reader = PdfReader(
                    str(path),
                    strict=True,
                )
        except Exception as error:
            raise ValueError(
                f"Could not read PDF carrier: {error}"
            ) from error

        if reader.is_encrypted:
            raise ValueError(
                "Encrypted PDFs are not supported by payload embedding/extraction."
            )

        if not reader.pages:
            raise ValueError(
                "PDF carrier must contain at least one page."
            )

        return reader

    @staticmethod
    def _bounded_embedded_stream(stream: Any, limit: int) -> bytes:
        """Decode a PDF embedded-file stream without allowing unbounded expansion."""
        raw = getattr(stream, "_data", None)
        if not isinstance(raw, (bytes, bytearray)):
            raise ValueError("PDF attachment raw stream is unavailable.")
        raw = bytes(raw)
        # Extraction must accept the same bounded size as embedding. The
        # compressed representation is subject to the same 128 MiB cap.
        if len(raw) > limit:
            raise ValueError("PDF attachment compressed stream exceeds the configured safety limit.")
        filter_value = stream.get("/Filter")
        if filter_value is None:
            decoded = raw
        else:
            filters = list(filter_value) if isinstance(filter_value, (list, tuple)) else [filter_value]
            names = [str(value) for value in filters]
            if len(names) != 1 or names[0] not in {"/FlateDecode", "/Fl"}:
                raise ValueError("PDF attachment uses an unsupported compression filter.")
            decompressor = zlib.decompressobj()
            decoded = decompressor.decompress(raw, limit + 1)
            if len(decoded) > limit or decompressor.unconsumed_tail:
                raise ValueError("PDF attachment expands beyond the configured size limit.")
            tail = decompressor.flush()
            if len(decoded) + len(tail) > limit:
                raise ValueError("PDF attachment expands beyond the configured size limit.")
            decoded += tail
        if len(decoded) > limit:
            raise ValueError("PDF attachment expands beyond the configured size limit.")
        return decoded

    @staticmethod
    def _attachment_values(
        reader: PdfReader,
        name: str,
    ) -> list[bytes]:
        """Read only the named attachment after checking declared stream sizes."""
        try:
            root = reader.trailer.get("/Root")
            root = root.get_object() if hasattr(root, "get_object") else root
            names = root.get("/Names") if root else None
            names = names.get_object() if hasattr(names, "get_object") else names
            embedded = names.get("/EmbeddedFiles") if names else None
            embedded = embedded.get_object() if hasattr(embedded, "get_object") else embedded
            name_array = embedded.get("/Names", []) if embedded else []
            values: list[bytes] = []
            for index in range(0, len(name_array), 2):
                attachment_name = str(name_array[index])
                if attachment_name != name:
                    continue
                spec = name_array[index + 1]
                spec = spec.get_object() if hasattr(spec, "get_object") else spec
                ef = spec.get("/EF", {})
                ef = ef.get_object() if hasattr(ef, "get_object") else ef
                stream_ref = ef.get("/UF") or ef.get("/F")
                if stream_ref is None:
                    continue
                stream = stream_ref.get_object() if hasattr(stream_ref, "get_object") else stream_ref
                params = stream.get("/Params")
                params = params.get_object() if hasattr(params, "get_object") else params
                declared_size = int(params.get("/Size", stream.get("/Length", 0))) if params else int(stream.get("/Length", 0))
                if declared_size > DocumentPayloadProcessor.MAX_DOCUMENT_PAYLOAD_SIZE + 4096:
                    raise ValueError("PDF payload attachment exceeds the 128 MB extraction limit.")
                data = DocumentPayloadProcessor._bounded_embedded_stream(
                    stream,
                    DocumentPayloadProcessor.MAX_DOCUMENT_PAYLOAD_SIZE + 4096,
                )
                values.append(data)
            return values
        except ValueError:
            raise
        except Exception as error:
            raise ValueError(f"Could not inspect PDF attachments safely: {type(error).__name__}: {error}") from error

    @classmethod
    def embed_pdf(
        cls,
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
    ) -> Path:
        # Keep the pypdf override active for lazy stream parsing and writing.
        with cls._pdf_limits():
            return cls._embed_pdf_with_limits(carrier_path, payload_path, output_path)

    @classmethod
    def _embed_pdf_with_limits(
        cls,
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
    ) -> Path:
        carrier_path = Path(carrier_path)
        payload_path = Path(payload_path)
        output_path = Path(output_path)

        cls._validate_paths(
            carrier_path,
            payload_path,
            output_path,
            ".pdf",
        )

        reader = cls._read_pdf(carrier_path)

        if cls._attachment_values(
            reader,
            cls.PDF_ATTACHMENT_NAME,
        ):
            raise ValueError(
                "PDF already contains an Infosec Toolkit payload attachment."
            )

        package = cls._build_package(payload_path)

        writer = PdfWriter()

        try:
            writer.clone_document_from_reader(reader)

            writer.add_attachment(
                cls.PDF_ATTACHMENT_NAME,
                package,
            )

            output_path.parent.mkdir(
                parents=True,
                exist_ok=True,
            )

            with exclusive_binary_file(output_path) as output_file:
                writer.write(output_file)
            if output_path.stat().st_size > cls.MAX_DOCUMENT_CARRIER_SIZE:
                output_path.unlink(missing_ok=True)
                raise ValueError("Embedded PDF would exceed the 256 MB extraction limit; use a smaller payload or carrier.")

        except Exception as error:
            raise ValueError(
                f"Could not embed payload in PDF: {error}"
            ) from error

        return output_path

    @classmethod
    def extract_pdf(
        cls,
        carrier_path: Path,
        output_dir: Path,
    ) -> Path:
        # The reader lazily resolves attachment objects; hold the increased
        # but bounded stream allowance for the full extraction operation.
        with cls._pdf_limits():
            return cls._extract_pdf_with_limits(carrier_path, output_dir)

    @classmethod
    def _extract_pdf_with_limits(
        cls,
        carrier_path: Path,
        output_dir: Path,
    ) -> Path:
        carrier_path = Path(carrier_path)
        output_dir = Path(output_dir)

        if not carrier_path.exists() or not carrier_path.is_file():
            raise FileNotFoundError(
                f"PDF carrier file not found: {carrier_path}"
            )

        reader = cls._read_pdf(carrier_path)

        values = cls._attachment_values(
            reader,
            cls.PDF_ATTACHMENT_NAME,
        )

        if len(values) != 1:
            raise ValueError(
                "No unique Infosec Toolkit payload attachment was found in this PDF."
            )

        recovered = PayloadCodec.decode(values[0])

        output_dir.mkdir(
            parents=True,
            exist_ok=True,
        )

        output_path = output_dir / recovered["filename"]

        if output_path.exists():
            raise FileExistsError(
                f"Recovered file already exists: {output_path}"
            )

        with exclusive_binary_file(output_path) as output_file:
            output_file.write(recovered["payload"])

        return output_path

    @classmethod
    def _validate_docx(
        cls,
        archive: zipfile.ZipFile,
    ) -> list[zipfile.ZipInfo]:
        entries = archive.infolist()

        if len(entries) > cls.MAX_DOCX_ENTRIES:
            raise ValueError(
                "DOCX package contains too many ZIP entries."
            )

        total_size = sum(
            item.file_size for item in entries
        )

        if total_size > cls.MAX_DOCX_EXPANDED_SIZE:
            raise ValueError(
                "DOCX expanded package exceeds the safety limit."
            )

        names = [
            item.filename for item in entries
        ]

        if len(names) != len(set(names)):
            raise ValueError(
                "DOCX package contains duplicate ZIP entry names."
            )

        if (
            "[Content_Types].xml" not in names
            or "word/document.xml" not in names
        ):
            raise ValueError(
                "Carrier is not a valid DOCX package."
            )

        for item in entries:
            if item.flag_bits & 0x1:
                raise ValueError(
                    "Encrypted ZIP entries are not supported in DOCX carriers."
                )

            if item.file_size > 0 and item.compress_size == 0:
                raise ValueError(
                    "DOCX contains an invalid compressed entry."
                )

            if (
                item.compress_size > 0
                and item.file_size / item.compress_size > 250
            ):
                raise ValueError(
                    "DOCX contains an unusually compressed ZIP entry."
                )

        return entries

    @classmethod
    def embed_docx(
        cls,
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
    ) -> Path:
        carrier_path = Path(carrier_path)
        payload_path = Path(payload_path)
        output_path = Path(output_path)

        cls._validate_paths(
            carrier_path,
            payload_path,
            output_path,
            ".docx",
        )

        package = cls._build_package(payload_path)

        output_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        try:
            with FileDetector.open_zip_package(carrier_path) as source:
                entries = cls._validate_docx(source)

                existing_names = {
                    item.filename for item in entries
                }

                if cls.DOCX_MEMBER_NAME in existing_names:
                    raise ValueError(
                        "DOCX already contains an Infosec Toolkit payload member."
                    )

                content_types_namespace = "http://schemas.openxmlformats.org/package/2006/content-types"
                ET.register_namespace("", content_types_namespace)
                content_types_root = ET.fromstring(source.read("[Content_Types].xml"))
                if not any(
                    element.tag.endswith("Default")
                    and element.attrib.get("Extension", "").lower() == "ifspayld"
                    for element in content_types_root
                ):
                    ET.SubElement(
                        content_types_root,
                        f"{{{content_types_namespace}}}Default",
                        {"Extension": "ifspayld", "ContentType": "application/octet-stream"},
                    )
                content_types_bytes = ET.tostring(
                    content_types_root, encoding="utf-8", xml_declaration=True
                )

                with exclusive_binary_file(output_path) as output_file:
                    with zipfile.ZipFile(output_file, "w") as destination:
                        destination.comment = source.comment

                        for info in entries:
                            if info.filename == "[Content_Types].xml":
                                destination.writestr(info, content_types_bytes)
                            else:
                                destination.writestr(info, source.read(info.filename))

                        destination.writestr(
                            cls.DOCX_MEMBER_NAME,
                            package,
                            compress_type=zipfile.ZIP_STORED,
                        )

        except Exception as error:
            if isinstance(error, ValueError):
                raise

            raise ValueError(
                f"Could not embed payload in DOCX: {error}"
            ) from error

        if output_path.stat().st_size > cls.MAX_DOCUMENT_CARRIER_SIZE:
            output_path.unlink(missing_ok=True)
            raise ValueError("Embedded DOCX would exceed the 256 MB extraction limit; use a smaller payload or carrier.")
        return output_path

    @classmethod
    def extract_docx(
        cls,
        carrier_path: Path,
        output_dir: Path,
    ) -> Path:
        carrier_path = Path(carrier_path)
        output_dir = Path(output_dir)

        if not carrier_path.exists() or not carrier_path.is_file():
            raise FileNotFoundError(
                f"DOCX carrier file not found: {carrier_path}"
            )
        if carrier_path.stat().st_size > cls.MAX_DOCUMENT_CARRIER_SIZE:
            raise ValueError("DOCX carrier exceeds the 100 MB safety limit.")

        try:
            with FileDetector.open_zip_package(carrier_path) as archive:
                entries = cls._validate_docx(archive)

                matches = [
                    item
                    for item in entries
                    if item.filename == cls.DOCX_MEMBER_NAME
                ]

                if len(matches) != 1:
                    raise ValueError(
                        "No unique Infosec Toolkit payload member was found in this DOCX."
                    )

                package = archive.read(matches[0])

        except zipfile.BadZipFile as error:
            raise ValueError(
                "DOCX carrier is not a readable ZIP package."
            ) from error

        recovered = PayloadCodec.decode(package)

        output_dir.mkdir(
            parents=True,
            exist_ok=True,
        )

        output_path = output_dir / recovered["filename"]

        if output_path.exists():
            raise FileExistsError(
                f"Recovered file already exists: {output_path}"
            )

        with exclusive_binary_file(output_path) as output_file:
            output_file.write(recovered["payload"])

        return output_path

    @classmethod
    def embed(
        cls,
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
    ) -> Path:
        # Dispatch on validated carrier content, not its filename suffix.
        detected_format = FileDetector().detect(Path(carrier_path))
        if detected_format == "pdf":
            return cls.embed_pdf(carrier_path, payload_path, output_path)
        if detected_format == "docx":
            return cls.embed_docx(carrier_path, payload_path, output_path)
        raise ValueError("Document payload processing supports PDF and DOCX carriers.")

    @classmethod
    def extract(
        cls,
        carrier_path: Path,
        output_dir: Path,
    ) -> Path:
        detected_format = FileDetector().detect(Path(carrier_path))
        if detected_format == "pdf":
            return cls.extract_pdf(carrier_path, output_dir)
        if detected_format == "docx":
            return cls.extract_docx(carrier_path, output_dir)
        raise ValueError("Document payload processing supports PDF and DOCX carriers.")
