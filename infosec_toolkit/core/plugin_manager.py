
from importlib import import_module
from inspect import isclass
from pkgutil import walk_packages

from .plugin_interface import BasePlugin


class PluginManager:
    """Discover plugins and maintain a format-to-plugin registry."""

    def __init__(
        self,
        package_name: str = "infosec_toolkit.plugins",
    ):
        self.package_name = package_name
        self.registry: dict[str, BasePlugin] = {}

    def discover_plugins(self) -> dict[str, BasePlugin]:
        """Find, load and register all available plugins."""

        self.registry.clear()

        package = import_module(self.package_name)

        for module_info in walk_packages(
            package.__path__,
            prefix=package.__name__ + ".",
        ):
            module = import_module(module_info.name)

            for candidate in vars(module).values():

                if (
                    isclass(candidate)
                    and issubclass(candidate, BasePlugin)
                    and candidate is not BasePlugin
                    and candidate.__module__ == module.__name__
                ):
                    plugin = candidate()

                    for file_format in plugin.supported_formats:
                        normalized_format = (
                            file_format.lower().lstrip(".")
                        )

                        if not normalized_format:
                            raise ValueError("Plugin has an empty format.")

                        if normalized_format in self.registry:
                            raise ValueError(
                                f"Duplicate plugin for {normalized_format}"
                            )

                        self.registry[normalized_format] = plugin

        return self.registry

    def get_plugin(self, file_format: str) -> BasePlugin:
        """Return the plugin responsible for a given format."""

        normalized_format = file_format.lower().lstrip(".")

        try:
            return self.registry[normalized_format]
        except KeyError:
            raise ValueError(
                f"No plugin registered for {normalized_format}"
            ) from None

    def get_supported_formats(self) -> tuple[str, ...]:
        """Return all registered file formats."""

        return tuple(sorted(self.registry))
