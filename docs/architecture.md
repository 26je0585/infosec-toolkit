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

## Adding a new plugin

1. Add a package below `infosec_toolkit/plugins/`.
2. Implement a class inheriting `BasePlugin`.
3. Provide `name` and `supported_formats`.
4. Implement `detect_format(path)` to identify the format from file contents (or use the default extension fallback when content signatures are unavailable).
5. Implement `analyze`, `embed` and `extract`.
6. Add tests for identification and all supported operations.

`PluginManager` walks the plugin package at runtime. The core payload dispatcher does not need a new format-specific branch when a new plugin is added.

## Data flow

Analysis: file → plugin detection → selected plugin analysis → header/external metadata checks → structured findings → terminal/text/JSON reports.

Embedding: carrier + payload → selected plugin → optional shared encryption workflow → format-specific embedding → new carrier file.

Extraction: carrier → selected plugin → temporary extracted package → optional authenticated decryption → original filename and payload written to the requested output folder.
