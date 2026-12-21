from __future__ import annotations

from pathlib import Path

import numpy as np
from PIL import Image, UnidentifiedImageError

from .image_capacity import ImageCapacityAnalyzer
from .payload_codec import PayloadCodec


class ImagePayloadProcessor:
    """Embed and recover a versioned payload package in PNG/BMP images.

    This first implementation uses a deterministic, sequential RGB LSB layout.
    It is a controlled prototype, not encryption or anti-detection technology.
    """

    SUPPORTED_FORMATS = {"png", "bmp"}
    MAX_IMAGE_PIXELS = ImageCapacityAnalyzer.MAX_IMAGE_PIXELS

    @classmethod
    def _load_pixels(
        cls,
        image_path: Path,
    ) -> tuple[str, np.ndarray, np.ndarray]:

        if not image_path.exists():
            raise FileNotFoundError(
                f"Image file not found: {image_path}"
            )

        if not image_path.is_file():
            raise ValueError(
                "The supplied image path is not a file."
            )

        try:
            with Image.open(image_path) as image:

                image_format = (image.format or "").lower()

                if image_format not in cls.SUPPORTED_FORMATS:
                    raise ValueError(
                        "Image payload processing supports PNG and BMP only."
                    )

                width, height = image.size

                if width <= 0 or height <= 0:
                    raise ValueError(
                        "Image dimensions must be greater than zero."
                    )

                if width * height > cls.MAX_IMAGE_PIXELS:
                    raise ValueError(
                        f"Image exceeds the {cls.MAX_IMAGE_PIXELS} pixel limit."
                    )

                image.load()

                preserve_alpha = image_format == "png" and (
                    "A" in image.getbands()
                    or "transparency" in image.info
                )

                working_image = image.convert(
                    "RGBA" if preserve_alpha else "RGB"
                )

                pixels = np.asarray(
                    working_image,
                    dtype=np.uint8,
                ).copy()

        except UnidentifiedImageError as error:
            raise ValueError(
                "The file is not a valid readable image."
            ) from error

        except (OSError, Image.DecompressionBombError) as error:
            raise ValueError(
                f"Could not safely read image: {error}"
            ) from error

        # Only the RGB channels are used.
        # Alpha values are not used for storing payload bits.
        rgb_values = pixels[:, :, :3].reshape(-1).copy()

        return image_format, pixels, rgb_values

    @staticmethod
    def _bytes_to_bits(data: bytes) -> np.ndarray:
        """Convert bytes into bits, most-significant bit first."""

        return np.unpackbits(
            np.frombuffer(data, dtype=np.uint8),
            bitorder="big",
        )

    @staticmethod
    def _read_lsb_bytes(
        rgb_values: np.ndarray,
        byte_count: int,
    ) -> bytes:

        required_bits = byte_count * 8

        if required_bits > rgb_values.size:
            raise ValueError(
                "Carrier image is too small to contain the requested data."
            )

        bits = np.bitwise_and(
            rgb_values[:required_bits],
            1,
        ).astype(np.uint8)

        return np.packbits(
            bits,
            bitorder="big",
        ).tobytes()

    @classmethod
    def embed(
        cls,
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
    ) -> Path:
        """Create a new image containing a versioned payload package."""

        carrier_path = Path(carrier_path)
        payload_path = Path(payload_path)
        output_path = Path(output_path)

        if not payload_path.exists():
            raise FileNotFoundError(
                f"Payload file not found: {payload_path}"
            )

        if not payload_path.is_file():
            raise ValueError(
                "The supplied payload path is not a file."
            )

        image_format, pixels, rgb_values = cls._load_pixels(
            carrier_path
        )

        expected_suffix = f".{image_format}"

        if output_path.suffix.lower() != expected_suffix:
            raise ValueError(
                f"Output filename must use the {expected_suffix} extension."
            )

        if output_path.resolve() == carrier_path.resolve():
            raise ValueError(
                "Output image must not overwrite the original carrier."
            )

        if output_path.resolve() == payload_path.resolve():
            raise ValueError(
                "Output image must not overwrite the original payload."
            )

        if output_path.exists():
            raise FileExistsError(
                f"Output file already exists: {output_path}"
            )

        payload_size = payload_path.stat().st_size

        # Check the configured payload limit before reading the file.
        package_size = PayloadCodec.required_size(
            payload_path.name,
            payload_size,
        )

        available_capacity_bytes = rgb_values.size // 8

        if package_size > available_capacity_bytes:
            raise ValueError(
                f"Insufficient image capacity. Package requires "
                f"{package_size} bytes; image capacity is "
                f"{available_capacity_bytes} bytes."
            )

        payload_bytes = payload_path.read_bytes()

        package = PayloadCodec.encode(
            payload_path.name,
            payload_bytes,
        )

        bits = cls._bytes_to_bits(package)

        if bits.size > rgb_values.size:
            raise ValueError(
                "Insufficient image capacity for the payload package."
            )

        # Replace only the least-significant bit of the required RGB values.
        rgb_values[:bits.size] = (
            (rgb_values[:bits.size] & 0xFE) | bits
        )

        # Put the modified RGB values back into the image.
        # The PNG alpha channel, if present, remains unchanged.
        pixels[:, :, :3] = rgb_values.reshape(
            pixels.shape[0],
            pixels.shape[1],
            3,
        )

        output_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        try:
            Image.fromarray(pixels).save(
                output_path,
                format=image_format.upper(),
            )
        except Exception:
            if output_path.exists():
                output_path.unlink()
            raise

        return output_path

    @classmethod
    def extract(
        cls,
        carrier_path: Path,
        output_dir: Path,
    ) -> Path:
        """Recover the payload and validate its package checksum."""

        carrier_path = Path(carrier_path)
        output_dir = Path(output_dir)

        _, _, rgb_values = cls._load_pixels(carrier_path)

        # First read the fixed package header.
        header_size = PayloadCodec.HEADER.size

        header_bytes = cls._read_lsb_bytes(
            rgb_values,
            header_size,
        )

        (
            magic,
            version,
            filename_size,
            payload_size,
            _,
        ) = PayloadCodec.HEADER.unpack(header_bytes)

        if magic != PayloadCodec.MAGIC:
            raise ValueError(
                "No supported payload package was found in this image."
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
            header_size
            + filename_size
            + payload_size
        )

        # Read the complete package and verify the checksum.
        package = cls._read_lsb_bytes(
            rgb_values,
            package_size,
        )

        recovered = PayloadCodec.decode(package)

        output_dir.mkdir(
            parents=True,
            exist_ok=True,
        )

        output_path = output_dir / recovered["filename"]

        if output_path.resolve().parent != output_dir.resolve():
            raise ValueError(
                "Recovered filename is not a safe output filename."
            )

        if output_path.exists():
            raise FileExistsError(
                f"Recovered file already exists: {output_path}"
            )

        # Exclusive creation prevents overwriting existing recovered files.
        with output_path.open("xb") as output_file:
            output_file.write(recovered["payload"])

        return output_path