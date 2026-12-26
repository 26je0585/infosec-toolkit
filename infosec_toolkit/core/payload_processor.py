from __future__ import annotations

from pathlib import Path

from .plugin_manager import PluginManager


class PayloadProcessor:
    """Dispatch payload operations through dynamically discovered plugins."""

    @classmethod
    def _get_plugin(cls, carrier_path: Path):
        carrier_path = Path(carrier_path)
        manager = PluginManager()
        manager.discover_plugins()
        plugin, detected_format = manager.detect_file(carrier_path)
        expected_suffix = f".{detected_format}"
        if carrier_path.suffix.lower() != expected_suffix:
            raise ValueError(
                f"Carrier contents are identified as {detected_format.upper()}, "
                f"but the filename extension is {carrier_path.suffix or '(none)'}. "
                f"Use the {expected_suffix} extension."
            )
        return plugin

    @classmethod
    def supported_formats(cls) -> tuple[str, ...]:
        manager = PluginManager()
        manager.discover_plugins()
        return manager.get_supported_formats()

    @classmethod
    def embed(
        cls,
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
        password: str | None = None,
    ) -> Path:
        plugin = cls._get_plugin(Path(carrier_path))
        return plugin.embed(
            Path(carrier_path),
            Path(payload_path),
            Path(output_path),
            password=password,
        )

    @classmethod
    def extract(
        cls,
        carrier_path: Path,
        output_dir: Path,
        password: str | None = None,
    ) -> Path:
        plugin = cls._get_plugin(Path(carrier_path))
        return plugin.extract(
            Path(carrier_path),
            Path(output_dir),
            password=password,
        )
