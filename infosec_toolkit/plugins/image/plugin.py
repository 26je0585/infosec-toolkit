from pathlib import Path
from typing import Any

from PIL import ExifTags, Image, ImageStat, UnidentifiedImageError

from ...core.image_capacity import ImageCapacityAnalyzer
from ...core.image_payload import ImagePayloadProcessor
from ...core.plugin_interface import BasePlugin


class ImagePlugin(BasePlugin):
    """Plugin responsible for PNG and BMP image operations."""

    @property
    def name(self) -> str:
        return "Image Plugin"

    @property
    def supported_formats(self) -> tuple[str, ...]:
        return ("png", "bmp")

    @staticmethod
    def _make_json_safe(value: Any) -> Any:
        """Convert metadata values into JSON-compatible values."""

        if isinstance(value, bytes):
            return f"[binary data: {len(value)} bytes]"

        if isinstance(value, (tuple, list)):
            return [
                ImagePlugin._make_json_safe(item)
                for item in value
            ]

        if isinstance(value, (str, int, float, bool)) or value is None:
            return value

        try:
            return float(value)
        except (TypeError, ValueError):
            return str(value)

    @staticmethod
    def _analyze_bit_planes(
        histogram: list[int],
    ) -> dict[str, Any]:
        """Count zero and one bits at each of the eight positions."""

        total_pixels = sum(histogram)
        bit_plane_results = {}

        for bit_position in range(8):

            one_count = sum(
                count
                for pixel_value, count in enumerate(histogram)
                if pixel_value & (1 << bit_position)
            )

            zero_count = total_pixels - one_count

            bit_plane_results[f"bit_{bit_position}"] = {
                "zero_count": zero_count,
                "one_count": one_count,
            }

        return bit_plane_results

    def analyze(self, carrier_path: Path) -> dict[str, Any]:
        """Inspect image properties, metadata, channels and capacity."""

        if not carrier_path.exists():
            raise FileNotFoundError(
                f"File not found: {carrier_path}"
            )

        if not carrier_path.is_file():
            raise ValueError(
                "The supplied path is not a file."
            )

        try:
            with Image.open(carrier_path) as image:

                width, height = image.size

                if (
                    width * height
                    > ImageCapacityAnalyzer.MAX_IMAGE_PIXELS
                ):
                    raise ValueError(
                        "Image exceeds the configured pixel analysis limit."
                    )

                image.load()

                image_format = (image.format or "").lower()

                if image_format not in self.supported_formats:
                    raise ValueError(
                        "The file is not a supported PNG or BMP image."
                    )

                original_mode = image.mode

                has_transparency = (
                    "A" in image.getbands()
                    or "transparency" in image.info
                )

                exif_metadata = {}

                for tag_id, value in image.getexif().items():

                    tag_name = ExifTags.TAGS.get(
                        tag_id,
                        str(tag_id),
                    )

                    if tag_name in {"GPSInfo", "MakerNote"}:
                        continue

                    exif_metadata[tag_name] = (
                        self._make_json_safe(value)
                    )

                metadata_fields = set(image.info.keys())
                metadata_fields.update(exif_metadata.keys())

                analysis_image = (
                    image.convert("RGBA")
                    if has_transparency
                    else image.convert("RGB")
                )

                channel_results = {}

                for channel_name in analysis_image.getbands():

                    channel = analysis_image.getchannel(channel_name)

                    statistics = ImageStat.Stat(channel)
                    minimum, maximum = channel.getextrema()
                    histogram = channel.histogram()

                    even_count = sum(histogram[0::2])
                    odd_count = sum(histogram[1::2])

                    bit_planes = self._analyze_bit_planes(
                        histogram
                    )

                    channel_results[channel_name] = {
                        "minimum": minimum,
                        "maximum": maximum,
                        "mean": round(statistics.mean[0], 3),
                        "standard_deviation": round(
                            statistics.stddev[0],
                            3,
                        ),
                        "lsb_parity": {
                            "even_values": even_count,
                            "odd_values": odd_count,
                        },
                        "bit_planes": bit_planes,
                    }

                payload_capacity = ImageCapacityAnalyzer.calculate(
                    width=width,
                    height=height,
                    carrier_format=image_format,
                )

                return {
                    "file_name": carrier_path.name,
                    "format": image_format,
                    "file_size_bytes": carrier_path.stat().st_size,
                    "width": width,
                    "height": height,
                    "pixel_count": width * height,
                    "original_mode": original_mode,
                    "analysis_mode": analysis_image.mode,
                    "has_transparency": has_transparency,
                    "metadata": {
                        "available_fields": sorted(metadata_fields),
                        "exif": exif_metadata,
                    },
                    "channels": channel_results,
                    "payload_capacity": payload_capacity,
                }

        except UnidentifiedImageError as error:
            raise ValueError(
                "The file is not a valid readable image."
            ) from error

        except (OSError, Image.DecompressionBombError) as error:
            raise ValueError(
                f"Could not safely read image: {error}"
            ) from error

    def embed(
        self,
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
        password: str | None = None,
    ) -> Path:
        """Embed a payload into a new PNG or BMP image."""

        if password is not None:
            raise ValueError(
                "Password protection is not implemented yet."
            )

        return ImagePayloadProcessor.embed(
            carrier_path,
            payload_path,
            output_path,
        )

    def extract(
        self,
        carrier_path: Path,
        output_dir: Path,
        password: str | None = None,
    ) -> Path:
        """Recover a payload from a PNG or BMP image."""

        if password is not None:
            raise ValueError(
                "Password protection is not implemented yet."
            )

        return ImagePayloadProcessor.extract(
            carrier_path,
            output_dir,
        )