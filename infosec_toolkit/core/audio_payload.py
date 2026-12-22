from __future__ import annotations

import struct
from pathlib import Path

from .payload_codec import PayloadCodec


class AudioPayloadProcessor:
    """Embed/recover a PayloadCodec package in integer-PCM WAV sample LSBs.

    One payload bit is stored in the least-significant bit of the first byte
    of each little-endian PCM sample. The WAV container and all non-audio
    chunks are copied byte-for-byte. Only uncompressed integer PCM is supported.
    """

    SUPPORTED_WIDTHS = {8, 16, 24, 32}
    RIFF_HEADER = struct.Struct("<4sI4s")
    CHUNK_HEADER = struct.Struct("<4sI")

    @classmethod
    def _parse_wave(cls, raw: bytes) -> dict[str, int]:
        if len(raw) < cls.RIFF_HEADER.size:
            raise ValueError("WAV file is shorter than the RIFF header.")

        riff, riff_size, wave = cls.RIFF_HEADER.unpack_from(raw)

        if riff != b"RIFF" or wave != b"WAVE":
            raise ValueError("Carrier is not a little-endian RIFF/WAVE file.")

        declared_end = riff_size + 8

        if declared_end > len(raw) or declared_end < cls.RIFF_HEADER.size:
            raise ValueError("WAV RIFF size is invalid or truncated.")

        fmt: tuple[int, int, int, int, int, int] | None = None
        data_offset: int | None = None
        data_size: int | None = None
        offset = cls.RIFF_HEADER.size

        while offset + cls.CHUNK_HEADER.size <= declared_end:
            chunk_id, chunk_size = cls.CHUNK_HEADER.unpack_from(raw, offset)
            chunk_start = offset + cls.CHUNK_HEADER.size
            chunk_end = chunk_start + chunk_size

            if chunk_end > declared_end:
                raise ValueError("WAV contains a truncated RIFF chunk.")

            if chunk_id == b"fmt ":
                if chunk_size < 16:
                    raise ValueError("WAV format chunk is incomplete.")

                fmt = struct.unpack_from("<HHIIHH", raw, chunk_start)

            elif chunk_id == b"data" and data_offset is None:
                data_offset = chunk_start
                data_size = chunk_size

            # RIFF chunks are padded to an even-byte boundary.
            offset = chunk_end + (chunk_size & 1)

        if fmt is None or data_offset is None or data_size is None:
            raise ValueError("WAV must contain both fmt and data chunks.")

        format_tag, channels, sample_rate, _byte_rate, block_align, bits = fmt

        if format_tag != 1:
            raise ValueError(
                "Only uncompressed integer PCM WAV files are supported; "
                "IEEE-float and extensible WAV formats are not supported."
            )

        if channels <= 0 or sample_rate <= 0:
            raise ValueError(
                "WAV channel count and sample rate must be positive."
            )

        if bits not in cls.SUPPORTED_WIDTHS:
            raise ValueError(
                "WAV sample width must be 8, 16, 24 or 32 bits."
            )

        bytes_per_sample = bits // 8

        if block_align != channels * bytes_per_sample:
            raise ValueError(
                "WAV block alignment does not match its PCM format."
            )

        if data_size == 0 or data_size % block_align != 0:
            raise ValueError(
                "WAV audio data is empty or has incomplete frames."
            )

        sample_count = data_size // bytes_per_sample

        return {
            "data_offset": data_offset,
            "data_size": data_size,
            "sample_count": sample_count,
            "sample_width_bytes": bytes_per_sample,
            "sample_rate": sample_rate,
            "channels": channels,
            "bits_per_sample": bits,
            "riff_end": declared_end,
        }

    @staticmethod
    def _validate_paths(
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
    ) -> None:
        if not carrier_path.exists() or not carrier_path.is_file():
            raise FileNotFoundError(
                f"WAV carrier file not found: {carrier_path}"
            )

        if not payload_path.exists() or not payload_path.is_file():
            raise FileNotFoundError(
                f"Payload file not found: {payload_path}"
            )

        if output_path.suffix.lower() != ".wav":
            raise ValueError(
                "Output filename must use the .wav extension."
            )

        if output_path.resolve() in {
            carrier_path.resolve(),
            payload_path.resolve(),
        }:
            raise ValueError(
                "Output WAV must not overwrite the carrier or payload."
            )

        if output_path.exists():
            raise FileExistsError(
                f"Output file already exists: {output_path}"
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

        cls._validate_paths(
            carrier_path,
            payload_path,
            output_path,
        )

        raw = carrier_path.read_bytes()
        info = cls._parse_wave(raw)

        payload_size = payload_path.stat().st_size

        package_size = PayloadCodec.required_size(
            payload_path.name,
            payload_size,
        )

        available_bytes = info["sample_count"] // 8

        if package_size > available_bytes:
            raise ValueError(
                f"Insufficient WAV capacity. Package requires "
                f"{package_size} bytes; capacity is {available_bytes} bytes."
            )

        package = PayloadCodec.encode(
            payload_path.name,
            payload_path.read_bytes(),
        )

        bits = [
            (byte >> shift) & 1
            for byte in package
            for shift in range(7, -1, -1)
        ]

        result = bytearray(raw)
        start = info["data_offset"]
        width = info["sample_width_bytes"]

        for bit_index, bit in enumerate(bits):
            sample_byte = start + bit_index * width
            result[sample_byte] = (
                (result[sample_byte] & 0xFE) | bit
            )

        output_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        try:
            output_path.write_bytes(result)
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
                f"WAV carrier file not found: {carrier_path}"
            )

        raw = carrier_path.read_bytes()
        info = cls._parse_wave(raw)

        start = info["data_offset"]
        width = info["sample_width_bytes"]
        sample_count = info["sample_count"]

        def read_bytes(byte_count: int) -> bytes:
            bit_count = byte_count * 8

            if bit_count > sample_count:
                raise ValueError(
                    "WAV carrier is too small for the embedded package."
                )

            output = bytearray(byte_count)

            for bit_index in range(bit_count):
                sample_byte = start + bit_index * width
                bit = raw[sample_byte] & 1

                output[bit_index // 8] |= (
                    bit << (7 - bit_index % 8)
                )

            return bytes(output)

        header_size = PayloadCodec.HEADER.size
        header = read_bytes(header_size)

        (
            magic,
            version,
            filename_size,
            payload_size,
            _checksum,
        ) = PayloadCodec.HEADER.unpack(header)

        if magic != PayloadCodec.MAGIC:
            raise ValueError(
                "No supported payload package was found in this WAV file."
            )

        if version != PayloadCodec.VERSION:
            raise ValueError(
                f"Unsupported payload package version: {version}."
            )

        if (
            filename_size == 0
            or filename_size > PayloadCodec.MAX_FILENAME_BYTES
        ):
            raise ValueError(
                "Payload package contains an invalid filename length."
            )

        PayloadCodec._validate_payload_size(payload_size)

        package_size = (
            header_size + filename_size + payload_size
        )

        if package_size > sample_count // 8:
            raise ValueError(
                "Embedded WAV payload is truncated or exceeds carrier capacity."
            )

        recovered = PayloadCodec.decode(
            read_bytes(package_size)
        )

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