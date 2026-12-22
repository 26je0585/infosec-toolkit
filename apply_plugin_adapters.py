from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parent


AUDIO_OLD = '''    def embed(
        self,
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
        password: str | None = None,
    ) -> Path:
        raise NotImplementedError(
            "Audio embedding is outside the current analysis-only phase."
        )

    def extract(
        self,
        carrier_path: Path,
        output_dir: Path,
        password: str | None = None,
    ) -> Path:
        raise NotImplementedError(
            "Audio extraction is outside the current analysis-only phase."
        )
'''


AUDIO_NEW = '''    def embed(
        self,
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
        password: str | None = None,
    ) -> Path:
        if password is not None:
            raise ValueError("Password protection is not implemented yet.")
        return AudioPayloadProcessor.embed(
            carrier_path, payload_path, output_path
        )

    def extract(
        self,
        carrier_path: Path,
        output_dir: Path,
        password: str | None = None,
    ) -> Path:
        if password is not None:
            raise ValueError("Password protection is not implemented yet.")
        return AudioPayloadProcessor.extract(carrier_path, output_dir)
'''


DOCUMENT_OLD = '''    def embed(
        self,
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
        password: str | None = None,
    ) -> Path:
        raise NotImplementedError(
            "Document embedding is outside the current analysis-only phase."
        )

    def extract(
        self,
        carrier_path: Path,
        output_dir: Path,
        password: str | None = None,
    ) -> Path:
        raise NotImplementedError(
            "Document extraction is outside the current analysis-only phase."
        )
'''


DOCUMENT_NEW = '''    def embed(
        self,
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
        password: str | None = None,
    ) -> Path:
        if password is not None:
            raise ValueError("Password protection is not implemented yet.")

        if Path(carrier_path).suffix.lower() == ".txt":
            from ...core.text_payload import TextPayloadProcessor

            return TextPayloadProcessor.embed(
                carrier_path, payload_path, output_path
            )

        from ...core.document_payload import DocumentPayloadProcessor

        return DocumentPayloadProcessor.embed(
            carrier_path, payload_path, output_path
        )

    def extract(
        self,
        carrier_path: Path,
        output_dir: Path,
        password: str | None = None,
    ) -> Path:
        if password is not None:
            raise ValueError("Password protection is not implemented yet.")

        if Path(carrier_path).suffix.lower() == ".txt":
            from ...core.text_payload import TextPayloadProcessor

            return TextPayloadProcessor.extract(
                carrier_path, output_dir
            )

        from ...core.document_payload import DocumentPayloadProcessor

        return DocumentPayloadProcessor.extract(
            carrier_path, output_dir
        )
'''


def transform(
    relative_path: str,
    import_line: str,
    old_block: str,
    new_block: str,
) -> tuple[Path, str]:
    path = ROOT / relative_path

    if not path.exists():
        raise SystemExit(
            f"Required project file was not found: {path}"
        )

    source = path.read_text(encoding="utf-8")

    if new_block in source:
        print(f"Already updated: {relative_path}")
        return path, source

    if source.count(old_block) != 1:
        raise SystemExit(
            f"Could not safely locate exactly one expected method block "
            f"in {relative_path}. No plugin files were changed. "
            "Compare your local file with the current repository version."
        )

    anchor = (
        "from ...core.plugin_interface import BasePlugin\n"
    )

    if import_line not in source and anchor not in source:
        raise SystemExit(
            f"Could not find the import anchor in {relative_path}; "
            "no plugin files were changed."
        )

    updated = source.replace(
        old_block,
        new_block,
        1,
    )

    if import_line not in updated:
        updated = updated.replace(
            anchor,
            anchor + import_line + "\n",
            1,
        )

    return path, updated


def main() -> None:
    # Check both files before writing either one.
    changes = [
        transform(
            "infosec_toolkit/plugins/audio/plugin.py",
            "from ...core.audio_payload import AudioPayloadProcessor",
            AUDIO_OLD,
            AUDIO_NEW,
        ),
        transform(
            "infosec_toolkit/plugins/document/plugin.py",
            "from ...core.plugin_interface import BasePlugin",
            DOCUMENT_OLD,
            DOCUMENT_NEW,
        ),
    ]

    for path, source in changes:
        path.write_text(
            source,
            encoding="utf-8",
        )

    print(
        "Plugin adapters are ready. "
        "WAV, TXT, PDF and DOCX now use the payload processors."
    )


if __name__ == "__main__":
    main()