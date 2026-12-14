
from pathlib import Path


class FileDetector:
    """Identify supported file formats using file signatures."""

    SIGNATURES = {
        "png": (b"\x89PNG\r\n\x1a\n", 0),
        "bmp": (b"BM", 0),
        "pdf": (b"%PDF-", 0),
        "zip": (b"PK\x03\x04", 0),
    }

    def detect(self, file_path: Path) -> str:
        """Detect a file format using its signature."""

        if not file_path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")

        if not file_path.is_file():
            raise ValueError("The supplied path is not a file.")

        with file_path.open("rb") as file:
            header = file.read(16)

        # A WAV file has RIFF at the beginning and WAVE at byte 8.
        if header[:4] == b"RIFF" and header[8:12] == b"WAVE":
            return "wav"

        for file_format, (signature, offset) in self.SIGNATURES.items():
            if header[offset:offset + len(signature)] == signature:
                return file_format

        raise ValueError("Unsupported or unrecognized file format.")
