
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


def test_specific_content_plugin_outranks_generic_text_fallback(tmp_path):
    from pathlib import Path
    from infosec_toolkit.core.plugin_interface import BasePlugin

    class GenericTextPlugin(BasePlugin):
        @property
        def name(self): return "Generic text"
        @property
        def supported_formats(self): return ("txt",)
        @property
        def detection_priority(self): return -100
        def detect_format(self, path): return "txt"
        def analyze(self, path): return {"format": "txt"}
        def embed(self, carrier_path, payload_path, output_path, password=None): return Path(output_path)
        def extract(self, carrier_path, output_dir, password=None): return Path(output_dir)

    class SvgPlugin(BasePlugin):
        @property
        def name(self): return "SVG specific"
        @property
        def supported_formats(self): return ("svg",)
        @property
        def detection_priority(self): return 10
        def detect_format(self, path): return "svg" if path.read_text(encoding="utf-8").lstrip().startswith("<svg") else None
        def analyze(self, path): return {"format": "svg"}
        def embed(self, carrier_path, payload_path, output_path, password=None): return Path(output_path)
        def extract(self, carrier_path, output_dir, password=None): return Path(output_dir)

    file_path = tmp_path / "vector.svg"
    file_path.write_text('<svg xmlns="http://www.w3.org/2000/svg"></svg>', encoding="utf-8")
    manager = PluginManager()
    manager.plugins = [GenericTextPlugin(), SvgPlugin()]
    plugin, detected = manager.detect_file(file_path)
    assert plugin.name == "SVG specific"
    assert detected == "svg"


def test_zip_archive_plugin_is_discovered():
    manager = PluginManager()
    manager.discover_plugins()
    assert manager.get_plugin("zip").name == "ZIP Archive Plugin"


def test_plugin_import_failure_is_recorded_without_stopping_discovery(tmp_path, monkeypatch):
    import sys
    package = tmp_path / "broken_plugins"
    package.mkdir()
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "bad.py").write_text('raise RuntimeError("intentional import failure")', encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    manager = PluginManager("broken_plugins")
    assert manager.discover_plugins() == {}
    assert manager.discovery_warnings
    assert "intentional import failure" in manager.discovery_warnings[0]
    sys.modules.pop("broken_plugins", None)
    sys.modules.pop("broken_plugins.bad", None)


def test_payload_formats_include_six_original_carriers_zip_and_video():
    from infosec_toolkit.core.payload_processor import PayloadProcessor
    formats = set(PayloadProcessor.supported_formats())
    assert {"bmp", "docx", "pdf", "png", "txt", "wav", "zip"}.issubset(formats)
    assert {"mp4", "mov", "mkv", "webm", "avi"}.issubset(formats)
    assert "jpeg" not in formats


def test_installed_entry_point_plugin_is_discovered_without_core_changes(monkeypatch):
    from pathlib import Path
    from infosec_toolkit.core.plugin_interface import BasePlugin
    import infosec_toolkit.core.plugin_manager as plugin_manager_module

    class ExternalJsonPlugin(BasePlugin):
        @property
        def name(self): return "External JSON"
        @property
        def supported_formats(self): return ("external-json",)
        def detect_format(self, path): return "external-json" if path.read_text(encoding="utf-8").startswith("EXTERNAL:") else None
        def analyze(self, path): return {"format": "external-json"}
        def embed(self, carrier_path, payload_path, output_path, password=None): return Path(output_path)
        def extract(self, carrier_path, output_dir, password=None): return Path(output_dir)

    class FakeEntryPoint:
        name = "external-json"
        def load(self): return ExternalJsonPlugin

    monkeypatch.setattr(plugin_manager_module, "entry_points", lambda **_kwargs: [FakeEntryPoint()])
    manager = PluginManager()
    manager.discover_plugins()

    sample = Path(__file__).parent / "sample_external_plugin.tmp"
    sample.write_text("EXTERNAL:{'ok': true}", encoding="utf-8")
    try:
        plugin, detected = manager.detect_file(sample)
        assert plugin.name == "External JSON"
        assert detected == "external-json"
    finally:
        sample.unlink(missing_ok=True)
