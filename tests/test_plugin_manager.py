
from infosec_toolkit.core.plugin_manager import PluginManager


def test_plugin_discovery():
    manager = PluginManager()
    plugins = manager.discover_plugins()

    assert "png" in plugins
    assert "bmp" in plugins


def test_get_png_plugin():
    manager = PluginManager()
    manager.discover_plugins()

    plugin = manager.get_plugin("png")

    assert plugin.name == "Image Plugin"


def test_get_bmp_plugin():
    manager = PluginManager()
    manager.discover_plugins()

    plugin = manager.get_plugin(".bmp")

    assert plugin.name == "Image Plugin"


def test_unknown_format():
    manager = PluginManager()
    manager.discover_plugins()

    try:
        manager.get_plugin("xyz")
        assert False, "Expected ValueError"
    except ValueError:
        pass
