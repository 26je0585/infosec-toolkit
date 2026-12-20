from __future__ import annotations

from pathlib import Path
from typing import Any

from PIL import Image, UnidentifiedImageError

from .payload_codec import PayloadCodec


class ImageCapacityAnalyzer:
    """Estimate theoretical capacity for one LSB per RGB channel.

    This module only calculates capacity. It does not change or encode
    image pixels. The alpha channel is excluded from the estimate.
    """

    SUPPORTED_FORMATS = {"png", "bmp"}
    MAX_IMAGE_PIXELS = 50_000_000
    DEFAULT_PAYLOAD_FILENAME = "payload.bin"

    @classmethod
    def calculate(
        cls,
        width: int,
        height: int,
        carrier_format: str,
        payload_filename: str = DEFAULT_PAYLOAD_FILENAME,
    ) -> dict[str, Any]:

        if isinstance(width, bool) or not isinstance(width, int):
            raise TypeError("Image width must be an integer.")

        if isinstance(height, bool) or not isinstance(height, int):
            raise TypeError("Image height must be an integer.")

        if width <= 0 or height <= 0:
            raise ValueError(
                "Image dimensions must be greater than zero."
            )

        normalized_format = carrier_format.lower().lstrip(".")

        if normalized_format not in cls.SUPPORTED_FORMATS:
            raise ValueError(
                "Image capacity analysis supports PNG and BMP only."
            )

        pixel_count = width * height

        if pixel_count > cls.MAX_IMAGE_PIXELS:
            raise ValueError(
                f"Image exceeds the {cls.MAX_IMAGE_PIXELS} "
                "pixel analysis limit."
            )

        eligible_channels = 3
        bits_per_channel = 1

        available_bits = (
            pixel_count * eligible_channels * bits_per_channel
        )

        available_bytes = available_bits // 8
        unused_bits = available_bits % 8

        # Calculate the header and filename overhead using our
        # existing payload package format.
        package_overhead = PayloadCodec.required_size(
            payload_filename,
            0,
        )

        can_fit_empty_package = available_bytes >= package_overhead

        maximum_payload_bytes = (
            available_bytes - package_overhead
            if can_fit_empty_package
            else None
        )

        return {
            "carrier_format": normalized_format,
            "width": width,
            "height": height,
            "pixel_count": pixel_count,
            "eligible_channels": ["R", "G", "B"],
            "bits_per_channel": bits_per_channel,
            "available_bits": available_bits,
            "available_bytes": available_bytes,
            "unused_capacity_bits": unused_bits,
            "payload_filename_used_for_estimate": payload_filename,
            "payload_package_overhead_bytes": package_overhead,
            "can_fit_empty_payload_package": can_fit_empty_package,
            "maximum_payload_bytes_for_example_filename": (
                maximum_payload_bytes
            ),
            "method": (
                "Theoretical one least-significant bit per RGB channel"
            ),
            "limitations": [
                "This is a theoretical estimate, not an embedding operation.",
                "The alpha channel is excluded.",
                "Actual capacity depends on the later carrier-processing design.",
                "Only lossless PNG and BMP formats are considered.",
            ],
        }

    @classmethod
    def analyze(
        cls,
        image_path: Path,
        payload_filename: str = DEFAULT_PAYLOAD_FILENAME,
    ) -> dict[str, Any]:

        if not image_path.exists():
            raise FileNotFoundError(
                f"Image file not found: {image_path}"
            )

        if not image_path.is_file():
            raise ValueError(
                "The supplied path is not a file."
            )

        try:
            with Image.open(image_path) as image:

                image_format = (image.format or "").lower()

                if image_format not in cls.SUPPORTED_FORMATS:
                    raise ValueError(
                        "Image capacity analysis supports PNG and BMP only."
                    )

                width, height = image.size

                if width <= 0 or height <= 0:
                    raise ValueError(
                        "Image dimensions must be greater than zero."
                    )

                if width * height > cls.MAX_IMAGE_PIXELS:
                    raise ValueError(
                        f"Image exceeds the {cls.MAX_IMAGE_PIXELS} "
                        "pixel analysis limit."
                    )

                image.load()

        except UnidentifiedImageError as error:
            raise ValueError(
                "The file is not a valid readable image."
            ) from error

        except (OSError, Image.DecompressionBombError) as error:
            raise ValueError(
                f"Could not safely read image: {error}"
            ) from error

        result = cls.calculate(
            width=width,
            height=height,
            carrier_format=image_format,
            payload_filename=payload_filename,
        )

        result["file_name"] = image_path.name
        result["file_size_bytes"] = image_path.stat().st_size

        return result