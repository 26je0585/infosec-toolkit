from __future__ import annotations

import zipfile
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
    MAX_DOCUMENT_CARRIER_SIZE = 100 * 1024 * 1024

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
            raise ValueError("Document carrier exceeds the 100 MB safety limit.")
        PayloadCodec._validate_payload_size(payload_path.stat().st_size)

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
            raise ValueError("PDF carrier exceeds the 100 MB safety limit.")
        try:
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
    def _attachment_values(
        reader: PdfReader,
        name: str,
    ) -> list[bytes]:
        try:
            attachments: Any = reader.attachments
            values = attachments.get(name, [])

            return (
                list(values)
                if isinstance(values, list)
                else [values]
            )

        except Exception as error:
            raise ValueError(
                f"Could not inspect PDF attachments: {error}"
            ) from error

    @classmethod
    def embed_pdf(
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

                with exclusive_binary_file(output_path) as output_file:
                    with zipfile.ZipFile(output_file, "w") as destination:
                        destination.comment = source.comment

                        for info in entries:
                            destination.writestr(
                                info,
                                source.read(info.filename),
                            )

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
        suffix = Path(carrier_path).suffix.lower()

        if suffix == ".pdf":
            return cls.embed_pdf(
                carrier_path,
                payload_path,
                output_path,
            )

        if suffix == ".docx":
            return cls.embed_docx(
                carrier_path,
                payload_path,
                output_path,
            )

        raise ValueError(
            "Document payload processing supports PDF and DOCX carriers."
        )

    @classmethod
    def extract(
        cls,
        carrier_path: Path,
        output_dir: Path,
    ) -> Path:
        suffix = Path(carrier_path).suffix.lower()

        if suffix == ".pdf":
            return cls.extract_pdf(
                carrier_path,
                output_dir,
            )

        if suffix == ".docx":
            return cls.extract_docx(
                carrier_path,
                output_dir,
            )

        raise ValueError(
            "Document payload processing supports PDF and DOCX carriers."
        )