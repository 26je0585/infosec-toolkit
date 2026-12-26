# Architecture

## Components

- `cli.py`: command-line commands, compact terminal report and interactive menu.
- `core/plugin_interface.py`: abstract plugin contract for formats, detection, analysis, embedding and extraction.
- `core/plugin_manager.py`: runtime package discovery, installed `infosec_toolkit.plugins` entry-point discovery, detection-priority handling and plugin-load warnings.
- `core/payload_processor.py`: delegates carrier operations to the selected plugin; it has no per-format dispatch table.
- `core/payload_workflow.py`: shared encryption/decryption and safe recovery workflow.
- `core/payload_codec.py`: legacy payload package, filename policy, size validation and CRC32.
- `core/payload_crypto.py`: Argon2id, AES-256-GCM, versioned envelope and HKDF-separated keys.
- `core/safe_io.py`: exclusive output creation and terminal-text sanitisation.
- `core/reporting.py`: compact human summary, verbose view, JSON export and text export.
- `plugins/image`: PNG/BMP/JPEG analysis, PNG/BMP payload operations and image LSB/bit-plane exports.
- `plugins/audio`: WAV analysis, spectrogram export and PCM payload operations.
- `plugins/document`: TXT/PDF/DOCX analysis and PDF/DOCX payload operations.
- `plugins/archive`: ZIP archive analysis plus ZIP payload operations.
- `plugins/video`: MP4/MOV/MKV/WebM/AVI analysis, frame previews and lossless FFV1/Matroska frame-LSB payload operations.

## Adding a plugin

1. Create a package under `infosec_toolkit/plugins/`.
2. Implement a `BasePlugin` subclass with a stable `name` and declared `supported_formats`.
3. Implement `detect_format(path)` using content signatures/structure when available. Do not infer solely from an extension if a content check is possible.
4. Implement `analyze`, `embed` and `extract`. If the format is analysis-only, keep the latter operations explicit and documented as unsupported.
5. Set `detection_priority` when a specialised text-like format might also match the generic TXT fallback. More-specific detectors should win.
6. Declare `payload_formats` only for formats that truly support both payload operations.
7. Add positive, negative, malformed-input, size-boundary and round-trip tests for each claimed operation.
8. Optionally publish the plugin class under the `infosec_toolkit.plugins` Python entry-point group in the installed distribution metadata.

The plugin manager uses `pkgutil.walk_packages` for built-ins and Python entry points for installed third-party plugins. Import or registration failures are recorded and displayed as warnings. Duplicate format claims are rejected. A plugin can be installed without changing the payload processor or core dispatch logic. Loading plugins imports and executes their Python code, so only install trusted plugins.

## Data flow

**Analysis:** input → plugin discovery → content-based plugin detection → format analysis → common header/signature checks → compact terminal summary + optional full JSON/text artifacts.

**Embedding:** carrier + payload → plugin detection → preflight size/capacity checks → optional authenticated encryption → format-specific embedding → exclusively created output carrier.

**Extraction:** carrier → plugin detection → package-size and filename validation → optional authenticated decryption → CRC/GCM verification → original filename and bytes written without overwriting existing output.

## Reporting design

The default terminal output is deliberately compact. It shows a small set of format-specific facts and up to eight review points. Full arrays, histograms, byte offsets, per-page/per-frame structures and detailed metadata remain in JSON. Exported PNG/bin artifacts are opt-in so a normal photo/video analysis does not flood the terminal.

## Resource limits

Every parser/decoder has explicit file, entry, pixel, frame, sample, recursion or expanded-size limits. Limits are part of the input format contract and should be updated with boundary tests whenever changed. Where analysis is sampled, the report states that fact.
