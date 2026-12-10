
from pathlib import Path
from typing import Any

from ...core.plugin_interface import BasePlugin


class ImagePlugin(BasePlugin):
    """Plugin responsible for PNG and BMP image operations."""

    @property
    def name(self) -> str:
        return "Image Plugin"

    @property
    def supported_formats(self) -> tuple[str, ...]:
        return ("png", "bmp")

    def analyze(self, carrier_path: Path) -> dict[str, Any]:
        raise NotImplementedError(
            "Image analysis will be implemented in the image forensics phase."
        )

    def embed(
        self,
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
        password: str | None = None,
    ) -> Path:
        raise NotImplementedError(
            "Image embedding will be implemented in the steganography phase."
        )

    def extract(
        self,
        carrier_path: Path,
        output_dir: Path,
        password: str | None = None,
    ) -> Path:
        raise NotImplementedError(
            "Image extraction will be implemented in the steganography phase."
        )
