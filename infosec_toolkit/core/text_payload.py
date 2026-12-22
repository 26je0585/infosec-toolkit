from __future__ import annotations

from pathlib import Path

from .payload_codec import PayloadCodec


class TextPayloadProcessor:
    """Store a payload in zero-width Unicode characters in a TXT carrier.

    Each package bit becomes U+200B (0) or U+200C (1), between invisible
    delimiters. The method is detectable by Unicode-aware forensic analysis
    and has a 2 MiB payload limit because each bit expands to one character.
    """

    ZERO = "\u200b"
    ONE = "\u200c"

    START = "\u2063\u2064\u2063\u2064\u2063\u2064"
    END = "\u2064\u2063\u2064\u2063\u2064\u2063"

    MAX_TEXT_PAYLOAD_SIZE = 2 * 1024 * 1024

    @staticmethod
    def _decode_carrier(data: bytes) -> tuple[str, str]:
        if data.startswith(
            (b"\x00\x00\xfe\xff", b"\xff\xfe\x00\x00")
        ):
            raise ValueError(
                "UTF-32 TXT carriers are not supported."
            )

        if data.startswith(b"\xff\xfe"):
            encoding = "utf-16-le"

        elif data.startswith(b"\xfe\xff"):
            encoding = "utf-16-be"

        elif data.startswith(b"\xef\xbb\xbf"):
            encoding = "utf-8-sig"

        else:
            encoding = "utf-8"

        try:
            decoded = data.decode(
                "utf-16"
                if encoding.startswith("utf-16-")
                else encoding
            )

            return decoded, encoding

        except UnicodeDecodeError as error:
            raise ValueError(
                "TXT carrier must be valid UTF-8 or BOM-marked UTF-16 text."
            ) from error

    @staticmethod
    def _encode_bits(package: bytes) -> str:
        return "".join(
            TextPayloadProcessor.ONE
            if (byte >> shift) & 1
            else TextPayloadProcessor.ZERO
            for byte in package
            for shift in range(7, -1, -1)
        )

    @classmethod
    def embed(
        cls,
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
    ) -> Path:
        carrier_path = Path(carrier_path)
        payload_path = Path(payload_path)
        output_path = Path(output_path)

        if not carrier_path.exists() or not carrier_path.is_file():
            raise FileNotFoundError(
                f"TXT carrier file not found: {carrier_path}"
            )

        if not payload_path.exists() or not payload_path.is_file():
            raise FileNotFoundError(
                f"Payload file not found: {payload_path}"
            )

        if carrier_path.suffix.lower() != ".txt":
            raise ValueError(
                "Text payload processing requires a .txt carrier."
            )

        if output_path.suffix.lower() != ".txt":
            raise ValueError(
                "Output filename must use the .txt extension."
            )

        if output_path.resolve() in {
            carrier_path.resolve(),
            payload_path.resolve(),
        }:
            raise ValueError(
                "Output TXT must not overwrite the carrier or payload."
            )

        if output_path.exists():
            raise FileExistsError(
                f"Output file already exists: {output_path}"
            )

        if payload_path.stat().st_size > cls.MAX_TEXT_PAYLOAD_SIZE:
            raise ValueError(
                f"TXT embedding supports payloads up to "
                f"{cls.MAX_TEXT_PAYLOAD_SIZE} bytes."
            )

        original_text, encoding = cls._decode_carrier(
            carrier_path.read_bytes()
        )

        if cls.START in original_text or cls.END in original_text:
            raise ValueError(
                "TXT carrier already contains an Infosec payload marker."
            )

        package = PayloadCodec.encode(
            payload_path.name,
            payload_path.read_bytes(),
        )

        hidden = (
            cls.START
            + cls._encode_bits(package)
            + cls.END
        )

        output_text = original_text + hidden

        output_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        try:
            encoded_output = output_text.encode(encoding)

            if encoding == "utf-16-le":
                encoded_output = b"\xff\xfe" + encoded_output

            elif encoding == "utf-16-be":
                encoded_output = b"\xfe\xff" + encoded_output

            output_path.write_bytes(encoded_output)

        except Exception:
            output_path.unlink(missing_ok=True)
            raise

        return output_path

    @classmethod
    def extract(
        cls,
        carrier_path: Path,
        output_dir: Path,
    ) -> Path:
        carrier_path = Path(carrier_path)
        output_dir = Path(output_dir)

        if not carrier_path.exists() or not carrier_path.is_file():
            raise FileNotFoundError(
                f"TXT carrier file not found: {carrier_path}"
            )

        if carrier_path.suffix.lower() != ".txt":
            raise ValueError(
                "Text payload extraction requires a .txt carrier."
            )

        text, _encoding = cls._decode_carrier(
            carrier_path.read_bytes()
        )

        if (
            text.count(cls.START) != 1
            or text.count(cls.END) != 1
        ):
            raise ValueError(
                "No unique supported payload was found in this TXT file."
            )

        start = text.index(cls.START) + len(cls.START)
        end = text.index(cls.END)

        if end < start:
            raise ValueError(
                "TXT payload markers are in the wrong order."
            )

        encoded = text[start:end]

        if not encoded or len(encoded) % 8:
            raise ValueError(
                "TXT payload bit stream is empty or incomplete."
            )

        output = bytearray(len(encoded) // 8)

        for index, character in enumerate(encoded):
            if character == cls.ONE:
                bit = 1

            elif character == cls.ZERO:
                bit = 0

            else:
                raise ValueError(
                    "TXT payload contains an unexpected character."
                )

            output[index // 8] |= (
                bit << (7 - index % 8)
            )

        package = bytes(output)

        if len(package) < PayloadCodec.HEADER.size:
            raise ValueError(
                "TXT payload package is truncated."
            )

        recovered = PayloadCodec.decode(package)

        output_dir.mkdir(
            parents=True,
            exist_ok=True,
        )

        output_path = output_dir / recovered["filename"]

        if output_path.exists():
            raise FileExistsError(
                f"Recovered file already exists: {output_path}"
            )

        output_path.write_bytes(recovered["payload"])

        return output_path