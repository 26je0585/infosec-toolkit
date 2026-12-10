
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any


class BasePlugin(ABC):
    """
    Common interface that every format-specific plugin must follow.
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """Return the plugin name."""
        pass

    @property
    @abstractmethod
    def supported_formats(self) -> tuple[str, ...]:
        """Return the file formats supported by this plugin."""
        pass

    def supports_format(self, file_format: str) -> bool:
        """Check whether this plugin supports a given format."""
        normalized_format = file_format.lower().lstrip(".")
        return normalized_format in self.supported_formats

    @abstractmethod
    def analyze(self, carrier_path: Path) -> dict[str, Any]:
        """Analyze a carrier file and return the findings."""
        pass

    @abstractmethod
    def embed(
        self,
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
        password: str | None = None,
    ) -> Path:
        """Embed a payload into a carrier and return the output path."""
        pass

    @abstractmethod
    def extract(
        self,
        carrier_path: Path,
        output_dir: Path,
        password: str | None = None,
    ) -> Path:
        """Extract a payload and return the extracted file path."""
        pass
