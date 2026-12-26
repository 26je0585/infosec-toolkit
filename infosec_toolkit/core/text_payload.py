from __future__ import annotations

from pathlib import Path

from .payload_codec import PayloadCodec
from .safe_io import exclusive_binary_file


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
    # The on-disk representation expands each byte to eight zero-width code points.
    # Keep the read limit above the worst-case UTF-8 representation so every
    # successfully embedded carrier remains extractable.
    MAX_TEXT_CARRIER_SIZE = 64 * 1024 * 1024
    SUPPORTED_TEXT_SUFFIXES = {".txt", ".md", ".csv", ".json"}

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

        # Format is selected from file content. Preserve a renamed carrier's
        # extension instead of rejecting an otherwise valid text file.
        if output_path.suffix.lower() not in cls.SUPPORTED_TEXT_SUFFIXES and output_path.suffix.lower() != carrier_path.suffix.lower():
            raise ValueError("Output text carrier should retain the input extension or use .txt, .md, .csv or .json.")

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

        if payload_path.name == PayloadCodec.ENCRYPTED_WRAPPER_FILENAME:
            PayloadCodec.validate_package_payload_size(payload_path.name, payload_path.stat().st_size)
        elif payload_path.stat().st_size > cls.MAX_TEXT_PAYLOAD_SIZE:
            raise ValueError(
                f"TXT embedding supports payloads up to "
                f"{cls.MAX_TEXT_PAYLOAD_SIZE} bytes."
            )

        if carrier_path.stat().st_size > cls.MAX_TEXT_CARRIER_SIZE:
            raise ValueError("TXT carrier exceeds the 64 MB safety limit.")

        # Preflight the final UTF representation before reading or expanding the
        # payload into millions of Python characters. Each encoded package byte
        # becomes eight zero-width code points. A 30 MB encrypted wrapper would
        # otherwise allocate several gigabytes before the old post-build limit.
        payload_size = payload_path.stat().st_size
        encoded_name = PayloadCodec._validate_filename(payload_path.name)
        PayloadCodec.validate_package_payload_size(payload_path.name, payload_size)
        if payload_path.name != PayloadCodec.ENCRYPTED_WRAPPER_FILENAME and payload_size > cls.MAX_TEXT_PAYLOAD_SIZE:
            raise ValueError(
                f"TXT embedding supports payloads up to {cls.MAX_TEXT_PAYLOAD_SIZE} bytes."
            )
        package_size = PayloadCodec.HEADER.size + len(encoded_name) + payload_size
        with carrier_path.open("rb") as source_stream:
            initial_bytes = source_stream.read(2)
        bytes_per_zero_width_character = 2 if initial_bytes in {b"\xff\xfe", b"\xfe\xff"} else 3
        marker_characters = len(cls.START) + len(cls.END)
        projected_size = carrier_path.stat().st_size + (
            marker_characters + package_size * 8
        ) * bytes_per_zero_width_character
        if projected_size > cls.MAX_TEXT_CARRIER_SIZE:
            raise ValueError(
                "The encoded TXT carrier would exceed the 64 MB extraction limit. "
                "The payload is too large for a zero-width text carrier."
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

        encoded_output = output_text.encode(encoding)

        # Enforce the same bound on write and read. Without this preflight a
        # successful embed could create a carrier that extraction refuses.
        if len(encoded_output) > cls.MAX_TEXT_CARRIER_SIZE:
            raise ValueError(
                "The encoded TXT carrier would exceed the 64 MB extraction limit. "
                "Use a smaller payload or a larger carrier format."
            )

        if encoding == "utf-16-le":
            encoded_output = b"\xff\xfe" + encoded_output

        elif encoding == "utf-16-be":
            encoded_output = b"\xfe\xff" + encoded_output

        with exclusive_binary_file(output_path) as output_file:
            output_file.write(encoded_output)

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

        if carrier_path.stat().st_size > cls.MAX_TEXT_CARRIER_SIZE:
            raise ValueError("TXT carrier exceeds the 64 MB safety limit.")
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

        with exclusive_binary_file(output_path) as output_file:
            output_file.write(recovered["payload"])

        return output_path