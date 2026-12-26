from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any


class BasePlugin(ABC):
    """Contract implemented by each independently discoverable format plugin."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Human-readable plugin name."""

    @property
    @abstractmethod
    def supported_formats(self) -> tuple[str, ...]:
        """File extensions handled by this plugin, without leading dots."""

    @property
    def detection_priority(self) -> int:
        """Higher values win when a generic and a specific plugin both match."""
        return 0

    @property
    def payload_formats(self) -> tuple[str, ...]:
        """Formats for which this plugin implements payload embed/extract."""
        return self.supported_formats

    def supports_format(self, file_format: str) -> bool:
        normalized = file_format.lower().lstrip(".")
        return normalized in {value.lower().lstrip(".") for value in self.supported_formats}

    def detect_format(self, carrier_path: Path) -> str | None:
        """Identify this plugin's format from content when overridden.

        The default is a conservative extension fallback. Plugins that can
        inspect signatures or parse their format should override this method.
        """
        suffix = carrier_path.suffix.lower().lstrip(".")
        return suffix if self.supports_format(suffix) else None

    @abstractmethod
    def analyze(self, carrier_path: Path) -> dict[str, Any]:
        """Return format-specific forensic findings.

        Optional report fields let third-party plugins extend the default UI:
        ``report_summary`` is a mapping or list of (label, value) pairs;
        ``review_points`` is a list of (REVIEW|INFO|OK, message) pairs or
        dictionaries with ``severity`` and ``message`` keys.
        """

    @abstractmethod
    def embed(
        self,
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
        password: str | None = None,
    ) -> Path:
        """Embed a payload and return the newly created carrier."""

    @abstractmethod
    def extract(
        self,
        carrier_path: Path,
        output_dir: Path,
        password: str | None = None,
    ) -> Path:
        """Extract a payload. Concrete plugins may expose extra options."""
