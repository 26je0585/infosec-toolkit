from __future__ import annotations

from importlib import import_module
from inspect import isclass
from pkgutil import walk_packages
from pathlib import Path
from types import ModuleType

from .plugin_interface import BasePlugin


class PluginManager:
    """Discover and register plugins without a format-specific core switch."""

    def __init__(self, package_name: str = "infosec_toolkit.plugins") -> None:
        self.package_name = package_name
        self.registry: dict[str, BasePlugin] = {}
        self.plugins: list[BasePlugin] = []
        self.discovery_warnings: list[str] = []

    @staticmethod
    def _plugin_classes(module: ModuleType):
        for candidate in vars(module).values():
            if (
                isclass(candidate)
                and issubclass(candidate, BasePlugin)
                and candidate is not BasePlugin
                and candidate.__module__ == module.__name__
            ):
                yield candidate

    def discover_plugins(self) -> dict[str, BasePlugin]:
        """Import plugin modules and register their declared formats."""
        self.registry.clear()
        self.plugins.clear()
        self.discovery_warnings.clear()
        package = import_module(self.package_name)

        for module_info in walk_packages(
            package.__path__,
            prefix=package.__name__ + ".",
        ):
            try:
                module = import_module(module_info.name)
            except Exception as error:
                self.discovery_warnings.append(
                    f"Plugin module {module_info.name!r} could not be loaded: {type(error).__name__}: {error}"
                )
                continue
            for candidate in self._plugin_classes(module):
                try:
                    plugin = candidate()
                    formats = tuple(
                        value.lower().lstrip(".")
                        for value in plugin.supported_formats
                    )
                    if not formats or any(not value for value in formats):
                        raise ValueError(f"Plugin {plugin.name!r} declares an empty format.")
                    duplicates = [value for value in formats if value in self.registry]
                    if duplicates:
                        other = self.registry[duplicates[0]]
                        raise ValueError(
                            f"Duplicate plugin for {duplicates[0]}: {other.name} and {plugin.name}."
                        )
                    for file_format in formats:
                        self.registry[file_format] = plugin
                    self.plugins.append(plugin)
                except Exception as error:
                    self.discovery_warnings.append(
                        f"Plugin class {candidate.__name__!r} could not be registered: {type(error).__name__}: {error}"
                    )
        return self.registry

    def detect_file(self, file_path: Path) -> tuple[BasePlugin, str]:
        """Ask discovered plugins to identify a file from its content.

        Returns the selected plugin and detected format. A newly added plugin
        can participate by implementing its own detect_format method.
        """
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"File not found: {path}")
        if not path.is_file():
            raise ValueError("The supplied path is not a file.")
        matches: list[tuple[BasePlugin, str]] = []
        for plugin in self.get_plugins():
            try:
                detected = plugin.detect_format(path)
            except Exception as error:
                self.discovery_warnings.append(
                    f"{plugin.name} could not inspect {path.name}: {type(error).__name__}: {error}"
                )
                continue
            if detected is None:
                continue
            normalized = detected.lower().lstrip(".")
            if not plugin.supports_format(normalized):
                raise ValueError(
                    f"Plugin {plugin.name!r} detected unsupported format {normalized!r}."
                )
            matches.append((plugin, normalized))
        if not matches:
            raise ValueError(f"Unsupported or unrecognized file format: {path.name}")
        if len(matches) > 1:
            highest_priority = max(plugin.detection_priority for plugin, _ in matches)
            matches = [
                item for item in matches
                if item[0].detection_priority == highest_priority
            ]
        if len(matches) > 1:
            names = ", ".join(plugin.name for plugin, _ in matches)
            raise ValueError(f"More than one plugin recognized {path.name}: {names}")
        return matches[0]

    def get_plugin(self, file_format: str) -> BasePlugin:
        normalized = file_format.lower().lstrip(".")
        if not self.registry:
            self.discover_plugins()
        try:
            return self.registry[normalized]
        except KeyError:
            raise ValueError(f"No plugin registered for {normalized}.") from None

    def get_supported_formats(self) -> tuple[str, ...]:
        if not self.registry:
            self.discover_plugins()
        return tuple(sorted(self.registry))

    def get_supported_payload_formats(self) -> tuple[str, ...]:
        if not self.registry:
            self.discover_plugins()
        return tuple(sorted({
            value.lower().lstrip(".")
            for plugin in self.plugins
            for value in plugin.payload_formats
        }))

    def get_plugins(self) -> tuple[BasePlugin, ...]:
        if not self.plugins:
            self.discover_plugins()
        return tuple(self.plugins)
