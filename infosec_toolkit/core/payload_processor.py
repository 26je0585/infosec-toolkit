from __future__ import annotations

from pathlib import Path
from inspect import signature, Parameter

from .plugin_manager import PluginManager


class PayloadProcessor:
    """Dispatch payload operations through dynamically discovered plugins."""

    last_discovery_warnings: list[str] = []

    @classmethod
    def _get_plugin(cls, carrier_path: Path):
        carrier_path = Path(carrier_path)
        manager = PluginManager()
        manager.discover_plugins()
        cls.last_discovery_warnings = list(manager.discovery_warnings)
        try:
            plugin, _detected_format = manager.detect_file(carrier_path)
        finally:
            cls.last_discovery_warnings = list(manager.discovery_warnings)
        return plugin

    @classmethod
    def supported_formats(cls) -> tuple[str, ...]:
        manager = PluginManager()
        manager.discover_plugins()
        cls.last_discovery_warnings = list(manager.discovery_warnings)
        return manager.get_supported_payload_formats()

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
        require_encrypted: bool = False,
        output_name: str | None = None,
    ) -> Path:
        plugin = cls._get_plugin(Path(carrier_path))
        extract_method = plugin.extract
        parameters = signature(extract_method).parameters
        supports_encryption_policy = (
            "require_encrypted" in parameters
            or any(item.kind is Parameter.VAR_KEYWORD for item in parameters.values())
        )
        if require_encrypted and not supports_encryption_policy:
            raise ValueError(
                f"Plugin {plugin.name} does not support enforcing encrypted payloads."
            )
        kwargs = {"password": password}
        if supports_encryption_policy:
            kwargs["require_encrypted"] = require_encrypted
        supports_output_name = (
            "output_name" in parameters
            or any(item.kind is Parameter.VAR_KEYWORD for item in parameters.values())
        )
        if supports_output_name and output_name is not None:
            kwargs["output_name"] = output_name
        elif output_name is not None:
            raise ValueError(f"Plugin {plugin.name} does not support custom recovered filenames.")
        return extract_method(Path(carrier_path), Path(output_dir), **kwargs)
