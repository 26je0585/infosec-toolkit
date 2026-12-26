
import wave
from pathlib import Path

import pytest
from PIL import Image
from docx import Document
from pypdf import PdfWriter

from infosec_toolkit.core.payload_crypto import PasswordRequiredError
from infosec_toolkit.core.payload_processor import PayloadProcessor


PASSWORD = "correct-horse-battery"

FORMATS = [
    ".png",
    ".bmp",
    ".wav",
    ".txt",
    ".pdf",
    ".docx",
]


def create_carrier(path: Path) -> Path:
    suffix = path.suffix.lower()

    if suffix in {".png", ".bmp"}:
        Image.new(
            "RGB",
            (64, 64),
            (100, 140, 180),
        ).save(path, format=suffix[1:].upper())

    elif suffix == ".wav":
        with wave.open(str(path), "wb") as audio:
            audio.setnchannels(1)
            audio.setsampwidth(2)
            audio.setframerate(44100)
            audio.writeframes(b"\x00\x00" * 4096)

    elif suffix == ".txt":
        path.write_text(
            "This is a normal text carrier file.\n" * 20,
            encoding="utf-8",
        )

    elif suffix == ".pdf":
        writer = PdfWriter()
        writer.add_blank_page(width=300, height=300)

        with path.open("wb") as output_file:
            writer.write(output_file)

    elif suffix == ".docx":
        document = Document()
        document.add_paragraph(
            "This is a normal DOCX carrier document."
        )
        document.save(path)

    else:
        raise ValueError(f"Unsupported test format: {suffix}")

    return path


@pytest.mark.parametrize("suffix", FORMATS)
def test_password_protected_round_trip_for_all_formats(
    tmp_path,
    suffix,
):
    carrier = create_carrier(tmp_path / f"carrier{suffix}")

    payload = tmp_path / "secret.txt"
    original_content = b"This is the original secret payload content."
    payload.write_bytes(original_content)

    protected_carrier = tmp_path / f"protected{suffix}"

    PayloadProcessor.embed(
        carrier,
        payload,
        protected_carrier,
        password=PASSWORD,
    )

    assert protected_carrier.exists()
    assert protected_carrier.stat().st_size > 0

    recovered_dir = tmp_path / f"recovered-{suffix[1:]}"

    with pytest.raises(PasswordRequiredError):
        PayloadProcessor.extract(
            protected_carrier,
            recovered_dir,
        )

    recovered_path = PayloadProcessor.extract(
        protected_carrier,
        recovered_dir,
        password=PASSWORD,
    )

    assert recovered_path.name == "secret.txt"
    assert recovered_path.read_bytes() == original_content


def test_wrong_password_cannot_recover_payload(tmp_path):
    carrier = create_carrier(tmp_path / "carrier.txt")

    payload = tmp_path / "secret.txt"
    payload.write_bytes(b"Password protected sample.")

    protected_carrier = tmp_path / "protected.txt"

    PayloadProcessor.embed(
        carrier,
        payload,
        protected_carrier,
        password=PASSWORD,
    )

    with pytest.raises(ValueError):
        PayloadProcessor.extract(
            protected_carrier,
            tmp_path / "recovered",
            password="incorrect-password",
        )


def test_docx_200kb_zero_payload_round_trip_with_encryption(tmp_path):
    carrier = create_carrier(tmp_path / "carrier.docx")
    payload = tmp_path / "large-zero-payload.bin"
    payload.write_bytes(b"\x00" * 200_000)
    protected = tmp_path / "protected.docx"

    PayloadProcessor.embed(carrier, payload, protected, password=PASSWORD)
    recovered = PayloadProcessor.extract(protected, tmp_path / "recovered", password=PASSWORD)

    assert recovered.read_bytes() == payload.read_bytes()
