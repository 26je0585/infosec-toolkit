from __future__ import annotations

import hashlib
import struct
import zlib
from pathlib import Path
from typing import Any

import numpy as np
from PIL import ExifTags, Image, ImageStat, UnidentifiedImageError

from ...core.image_capacity import ImageCapacityAnalyzer
from ...core.image_payload import ImagePayloadProcessor
from ...core.payload_workflow import embed_with_processor, extract_with_processor
from ...core.plugin_interface import BasePlugin


class ImagePlugin(BasePlugin):
    """Detailed PNG/BMP analysis and payload operations."""

    PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
    MAX_PNG_CHUNKS = 100_000
    EXACT_COLOR_LIMIT = 5_000_000

    @property
    def name(self) -> str:
        return "Image Plugin"

    @property
    def supported_formats(self) -> tuple[str, ...]:
        return ("png", "bmp")

    def detect_format(self, carrier_path: Path) -> str | None:
        try:
            with Image.open(carrier_path) as image:
                detected = (image.format or "").lower()
            return detected if self.supports_format(detected) else None
        except (OSError, UnidentifiedImageError):
            return None

    @staticmethod
    def _json_safe(value: Any) -> Any:
        if isinstance(value, bytes):
            return {
                "type": "binary",
                "length_bytes": len(value),
                "sha256": hashlib.sha256(value).hexdigest(),
            }
        if isinstance(value, (tuple, list)):
            return [ImagePlugin._json_safe(item) for item in value]
        if isinstance(value, dict):
            return {str(k): ImagePlugin._json_safe(v) for k, v in value.items()}
        if isinstance(value, (str, int, float, bool)) or value is None:
            return value
        try:
            return float(value)
        except (TypeError, ValueError):
            return str(value)

    @staticmethod
    def _entropy(histogram: np.ndarray) -> float:
        total = int(histogram.sum())
        if total == 0:
            return 0.0
        probabilities = histogram[histogram > 0].astype(np.float64) / total
        entropy = float(-np.sum(probabilities * np.log2(probabilities)))
        return 0.0 if abs(entropy) < 1e-12 else entropy

    @classmethod
    def _channel_analysis(cls, channel: Image.Image) -> dict[str, Any]:
        values = np.asarray(channel, dtype=np.uint8).reshape(-1)
        histogram = np.bincount(values, minlength=256).astype(np.int64)
        even_count = int(histogram[0::2].sum())
        odd_count = int(histogram[1::2].sum())
        lsb = values & 1
        transitions = int(np.count_nonzero(lsb[1:] != lsb[:-1])) if lsb.size > 1 else 0
        total = int(values.size)
        bit_planes: dict[str, dict[str, int | float]] = {}
        for bit in range(8):
            ones = int(sum(histogram[value] for value in range(256) if value & (1 << bit)))
            zeros = total - ones
            bit_planes[f"bit_{bit}"] = {
                "zero_count": zeros,
                "one_count": ones,
                "one_percentage": round((ones / total) * 100, 5) if total else 0.0,
            }
        stats = ImageStat.Stat(channel)
        minimum, maximum = channel.getextrema()
        return {
            "minimum": int(minimum),
            "maximum": int(maximum),
            "mean": round(float(stats.mean[0]), 5),
            "median": round(float(np.median(values)), 5) if total else 0,
            "standard_deviation": round(float(stats.stddev[0]), 5),
            "unique_values": int(np.count_nonzero(histogram)),
            "entropy_bits": round(cls._entropy(histogram), 7),
            "lsb_parity": {
                "even_values": total - odd_count,
                "odd_values": odd_count,
            },
            "lsb_analysis": {
                "zero_bits": total - odd_count,
                "one_bits": odd_count,
                "one_percentage": round((odd_count / total) * 100, 5) if total else 0.0,
                "adjacent_bit_transitions": transitions,
                "transition_rate": round(transitions / max(1, total - 1), 7),
                "interpretation": "A statistical indicator only; it does not prove hidden data.",
            },
            "bit_planes": bit_planes,
            "histogram_256_bins": histogram.tolist(),
        }

    @classmethod
    def _png_structure(cls, path: Path) -> dict[str, Any]:
        chunks: list[dict[str, Any]] = []
        warnings: list[str] = []
        file_size = path.stat().st_size
        with path.open("rb") as stream:
            if stream.read(8) != cls.PNG_SIGNATURE:
                return {"valid_signature": False, "chunks": [], "warnings": ["Invalid PNG signature."]}
            seen_iend = False
            trailing_bytes = None
            ihdr: dict[str, Any] | None = None
            while stream.tell() < file_size and len(chunks) < cls.MAX_PNG_CHUNKS:
                header = stream.read(8)
                if len(header) != 8:
                    warnings.append("Truncated PNG chunk header.")
                    break
                length, chunk_type = struct.unpack(">I4s", header)
                if length > file_size - stream.tell() - 4:
                    warnings.append(f"Chunk {chunk_type.decode('ascii', 'replace')} extends beyond file end.")
                    break
                crc = zlib.crc32(chunk_type)
                remaining = length
                chunk_data_prefix = bytearray()
                while remaining:
                    block = stream.read(min(64 * 1024, remaining))
                    if not block:
                        warnings.append("Truncated PNG chunk data.")
                        remaining = -1
                        break
                    if len(chunk_data_prefix) < 32:
                        chunk_data_prefix.extend(block[: 32 - len(chunk_data_prefix)])
                    crc = zlib.crc32(block, crc)
                    remaining -= len(block)
                if remaining < 0:
                    break
                crc_bytes = stream.read(4)
                if len(crc_bytes) != 4:
                    warnings.append("Missing PNG chunk CRC.")
                    break
                stored_crc = int.from_bytes(crc_bytes, "big")
                crc_valid = (crc & 0xFFFFFFFF) == stored_crc
                name = chunk_type.decode("ascii", "replace")
                chunk_record = {
                    "type": name,
                    "length_bytes": length,
                    "crc_valid": crc_valid,
                    "critical": bool(chunk_type[0] & 0x20 == 0),
                }
                chunks.append(chunk_record)
                if not crc_valid:
                    warnings.append(f"CRC mismatch in {name} chunk.")
                if name == "IHDR" and len(chunk_data_prefix) >= 13:
                    data = bytes(chunk_data_prefix)
                    width, height, bit_depth, color_type, compression, filtering, interlace = struct.unpack(">IIBBBBB", data[:13])
                    ihdr = {
                        "width": width,
                        "height": height,
                        "bit_depth": bit_depth,
                        "color_type": color_type,
                        "compression_method": compression,
                        "filter_method": filtering,
                        "interlace_method": interlace,
                    }
                if name == "IEND":
                    seen_iend = True
                    trailing_bytes = file_size - stream.tell()
                    break
            if len(chunks) >= cls.MAX_PNG_CHUNKS:
                warnings.append("PNG chunk count exceeded the configured inspection limit.")
        return {
            "valid_signature": True,
            "chunk_count": len(chunks),
            "chunks": chunks,
            "ihdr": ihdr,
            "iend_found": seen_iend,
            "trailing_bytes_after_iend": trailing_bytes,
            "appended_data_detected": bool(trailing_bytes),
            "crc_error_count": sum(1 for item in chunks if not item["crc_valid"]),
            "warnings": warnings,
            "interpretation": "PNG chunk CRCs and trailing bytes are structural indicators; review warnings in context.",
        }

    @staticmethod
    def _bmp_structure(path: Path) -> dict[str, Any]:
        file_size = path.stat().st_size
        with path.open("rb") as stream:
            header = stream.read(138)
        if len(header) < 26 or header[:2] != b"BM":
            return {"valid_signature": False, "warnings": ["Invalid or incomplete BMP header."]}
        declared_size = int.from_bytes(header[2:6], "little")
        pixel_offset = int.from_bytes(header[10:14], "little")
        dib_size = int.from_bytes(header[14:18], "little")
        result: dict[str, Any] = {
            "valid_signature": True,
            "declared_file_size_bytes": declared_size,
            "actual_file_size_bytes": file_size,
            "pixel_data_offset": pixel_offset,
            "dib_header_size": dib_size,
            "declared_size_matches": declared_size in (0, file_size),
            "appended_bytes_after_declared_size": max(0, file_size - declared_size) if declared_size else None,
        }
        if dib_size >= 40 and len(header) >= 54:
            width, height, planes, bits, compression, image_size = struct.unpack_from("<iiHHII", header, 18)
            row_stride = ((abs(width) * bits + 31) // 32) * 4 if width and bits else 0
            expected_pixel_bytes = row_stride * abs(height)
            result.update({
                "width": width,
                "height": height,
                "planes": planes,
                "bits_per_pixel": bits,
                "compression_code": compression,
                "declared_pixel_data_size": image_size,
                "calculated_pixel_data_size": expected_pixel_bytes,
                "row_stride_bytes": row_stride,
                "pixel_data_end_offset": pixel_offset + expected_pixel_bytes,
                "trailing_bytes_after_pixel_array": max(0, file_size - (pixel_offset + expected_pixel_bytes)),
            })
        result["warnings"] = []
        if declared_size not in (0, file_size):
            result["warnings"].append("BMP declared size differs from actual file size.")
        return result

    @staticmethod
    def _correlations(image: Image.Image, sample_limit: int = 1_000_000) -> dict[str, Any]:
        rgb = np.asarray(image.convert("RGB"), dtype=np.uint8).reshape(-1, 3)
        if rgb.shape[0] > sample_limit:
            step = max(1, rgb.shape[0] // sample_limit)
            rgb = rgb[::step][:sample_limit]
        matrix = rgb.astype(np.float64)
        names = ("red", "green", "blue")
        results: dict[str, Any] = {}
        for i, j in ((0, 1), (0, 2), (1, 2)):
            left, right = matrix[:, i], matrix[:, j]
            if float(np.std(left)) == 0 or float(np.std(right)) == 0:
                correlation = None
            else:
                correlation = float(np.corrcoef(left, right)[0, 1])
            results[f"{names[i]}_{names[j]}_correlation"] = (
                round(correlation, 7) if correlation is not None and np.isfinite(correlation) else None
            )
        return results

    def analyze(self, carrier_path: Path) -> dict[str, Any]:
        carrier_path = Path(carrier_path)
        if not carrier_path.exists():
            raise FileNotFoundError(f"File not found: {carrier_path}")
        if not carrier_path.is_file():
            raise ValueError("The supplied path is not a file.")
        try:
            with Image.open(carrier_path) as image:
                width, height = image.size
                if width <= 0 or height <= 0:
                    raise ValueError("Image dimensions must be positive.")
                if width * height > ImageCapacityAnalyzer.MAX_IMAGE_PIXELS:
                    raise ValueError("Image exceeds the configured pixel analysis limit.")
                image.load()
                image_format = (image.format or "").lower()
                if image_format not in self.supported_formats:
                    raise ValueError("The file is not a supported PNG or BMP image.")
                original_mode = image.mode
                has_transparency = "A" in image.getbands() or "transparency" in image.info
                analysis_image = image.convert("RGBA" if has_transparency else "RGB")
                channel_results = {
                    channel_name: self._channel_analysis(analysis_image.getchannel(channel_name))
                    for channel_name in analysis_image.getbands()
                }
                metadata: dict[str, Any] = {
                    "info_fields": {str(k): self._json_safe(v) for k, v in image.info.items()},
                    "exif": {},
                }
                for tag_id, value in image.getexif().items():
                    tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                    metadata["exif"][tag_name] = self._json_safe(value)
                icc_profile = image.info.get("icc_profile")
                metadata["icc_profile"] = {
                    "present": bool(icc_profile),
                    "length_bytes": len(icc_profile) if isinstance(icc_profile, bytes) else 0,
                    "sha256": hashlib.sha256(icc_profile).hexdigest() if isinstance(icc_profile, bytes) else None,
                }
                color_count: int | None = None
                top_colors: list[dict[str, Any]] = []
                if width * height <= self.EXACT_COLOR_LIMIT:
                    colors = analysis_image.convert("RGB").getcolors(maxcolors=self.EXACT_COLOR_LIMIT + 1)
                    if colors is not None:
                        color_count = len(colors)
                        top_colors = [
                            {"rgb": list(color), "pixel_count": count}
                            for count, color in sorted(colors, reverse=True)[:10]
                        ]
                payload_capacity = ImageCapacityAnalyzer.calculate(width, height, image_format)
                structure = self._png_structure(carrier_path) if image_format == "png" else self._bmp_structure(carrier_path)
                frames = int(getattr(image, "n_frames", 1))
                report = {
                    "file_name": carrier_path.name,
                    "format": image_format,
                    "file_size_bytes": carrier_path.stat().st_size,
                    "file_size_kib": round(carrier_path.stat().st_size / 1024, 3),
                    "width": width,
                    "height": height,
                    "pixel_count": width * height,
                    "aspect_ratio": round(width / height, 6),
                    "original_mode": original_mode,
                    "analysis_mode": analysis_image.mode,
                    "band_names": list(analysis_image.getbands()),
                    "has_transparency": has_transparency,
                    "frame_count": frames,
                    "metadata": metadata,
                    "channels": channel_results,
                    "color_analysis": {
                        "unique_rgb_color_count": color_count,
                        "exact_color_count_calculated": color_count is not None,
                        "most_common_colors": top_colors,
                        "channel_correlations_sampled": self._correlations(analysis_image),
                    },
                    "structure_analysis": structure,
                    "payload_capacity": payload_capacity,
                    "analysis_notes": [
                        "All 256 histogram bins are included for every image channel.",
                        "LSB and bit-plane statistics are screening indicators, not proof of concealed data.",
                        "Exact unique-color counting is skipped above the configured pixel threshold to control memory use.",
                        "GPS and camera-specific metadata are reported only when Pillow exposes them in a decoded form.",
                    ],
                }
                return report
        except UnidentifiedImageError as error:
            raise ValueError("The file is not a valid readable image.") from error
        except (OSError, Image.DecompressionBombError) as error:
            raise ValueError(f"Could not safely read image: {error}") from error

    def embed(self, carrier_path: Path, payload_path: Path, output_path: Path, password: str | None = None) -> Path:
        return embed_with_processor(
            ImagePayloadProcessor,
            carrier_path,
            payload_path,
            output_path,
            password,
            keyed_image_placement=True,
        )

    def extract(self, carrier_path: Path, output_dir: Path, password: str | None = None) -> Path:
        return extract_with_processor(
            ImagePayloadProcessor,
            carrier_path,
            output_dir,
            password,
            keyed_image_placement=True,
        )
