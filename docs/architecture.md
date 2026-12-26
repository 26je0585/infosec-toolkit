# Architecture

## Main components

- `infosec_toolkit/cli.py`: the unified command-line entry point and interactive menu.
- `core/plugin_interface.py`: the common analysis, embed and extract contract.
- `core/plugin_manager.py`: discovers plugin modules and asks plugins to identify files from their contents.
- `core/payload_processor.py`: routes payload operations through the discovered plugin; it contains no format-specific dispatch table.
- `core/payload_workflow.py`: shared optional encryption/decryption workflow used by all carrier plugins.
- `core/payload_codec.py`: versioned package format, safe filename validation and legacy CRC32 integrity check.
- `core/payload_crypto.py`: Argon2id key derivation, AES-256-GCM and keyed image-position permutation.
- `plugins/image`: PNG/BMP analysis and operations.
- `plugins/audio`: WAV analysis and operations.
- `plugins/document`: TXT/PDF/DOCX analysis and operations.
- `plugins/archive`: read-only ZIP archive analysis; the plugin does not extract, execute, embed or recover archive members.

## Adding a new plugin

1. Add a package below `infosec_toolkit/plugins/`.
2. Implement a class inheriting `BasePlugin`.
3. Provide `name` and `supported_formats`.
4. Implement `detect_format(path)` to identify the format from file contents (or use the default extension fallback when content signatures are unavailable).
5. Implement `analyze`, `embed` and `extract`. Analysis-only plugins may raise `NotImplementedError` for payload operations and must say so in their documentation.
6. Set `detection_priority` when a specific text-like format could also match the generic TXT plugin. Specific detectors should use a higher priority than the TXT fallback (`-100`).
7. Add tests for detection, collision priority and every operation the plugin claims to support.

`PluginManager` walks the plugin package at runtime. The core payload dispatcher does not need a new format-specific branch when a new plugin is added. A text-like plugin may require a detector priority so generic text fallback does not win. Payload embedding/extraction also verifies the filename extension matches the detected carrier format; analysis itself uses content detection. `payload_formats` distinguishes formats that support embed/extract from analysis-only formats, so the interactive payload-format list does not incorrectly advertise JPEG or ZIP as carriers. JPEG and ZIP currently illustrate analysis-only plugins.

## Data flow

Analysis: file → plugin detection → selected plugin analysis → header/external metadata checks → structured findings → terminal/text/JSON reports.

Embedding: carrier + payload → selected plugin → optional shared encryption workflow → format-specific embedding → new carrier file.

Extraction: carrier → selected plugin → temporary extracted package → optional authenticated decryption → original filename and payload written to the requested output folder.
