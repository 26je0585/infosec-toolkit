from __future__ import annotations

import hashlib
import math
import re
import struct
import zlib
from pathlib import Path
from typing import Any

import numpy as np
from PIL import ExifTags, Image, ImageStat, UnidentifiedImageError
from PIL.PngImagePlugin import PngInfo

from ...core.image_capacity import ImageCapacityAnalyzer
from ...core.file_detector import FileDetector
from ...core.image_payload import ImagePayloadProcessor
from ...core.payload_crypto import PayloadCrypto
from ...core.media_containers import WALKERS, budget
from ...core.signature_scanner import find_stream_signature
from ...core.payload_workflow import embed_with_processor, extract_with_processor
from ...core.plugin_interface import BasePlugin
from ...core.safe_io import exclusive_binary_file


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
        # GIF, TIFF and WebP are analysis-only. Payload embedding remains
        # deliberately limited to PNG/BMP where the carrier layout is controlled.
        return ("png", "bmp", "jpeg", "gif", "tiff", "webp")

    @property
    def payload_formats(self) -> tuple[str, ...]:
        return ("png", "bmp")

    def detect_format(self, carrier_path: Path) -> str | None:
        # Signature detection intentionally does not decode pixels. A damaged
        # PNG must still reach this plugin so its chunk structure can be reported.
        try:
            with Path(carrier_path).open("rb") as stream:
                header = stream.read(8)
            if header == self.PNG_SIGNATURE:
                return "png"
            if header.startswith(b"BM") and FileDetector.is_bmp_file(Path(carrier_path)):
                return "bmp"
            if header.startswith(b"\xff\xd8\xff"):
                return "jpeg"
            if header.startswith((b"GIF87a", b"GIF89a")):
                return "gif"
            if header[:4] in {b"II*\x00", b"MM\x00*", b"II+\x00", b"MM\x00+"}:
                return "tiff"
            if header[:4] == b"RIFF" and len(header) >= 8:
                # RIFF's form type is at bytes 8–11; read it separately below.
                with Path(carrier_path).open("rb") as stream:
                    riff_header = stream.read(12)
                if len(riff_header) == 12 and riff_header[8:12] == b"WEBP":
                    return "webp"
        except OSError:
            return None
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
    def _regularized_gamma_q(shape: float, value: float) -> float:
        """Regularized upper incomplete gamma for chi-square tail probabilities."""
        if shape <= 0 or value < 0:
            return 1.0
        if value == 0:
            return 1.0
        log_factor = -value + shape * math.log(value) - math.lgamma(shape)
        epsilon = 1e-12
        tiny = 1e-300
        if value < shape + 1.0:
            term = 1.0 / shape
            total = term
            current = shape
            for _ in range(10_000):
                current += 1.0
                term *= value / current
                total += term
                if abs(term) <= abs(total) * epsilon:
                    break
            lower = total * math.exp(log_factor)
            return min(1.0, max(0.0, 1.0 - lower))

        b = value + 1.0 - shape
        c = 1.0 / tiny
        d = 1.0 / max(b, tiny)
        fraction = d
        for index in range(1, 10_001):
            coefficient = -index * (index - shape)
            b += 2.0
            d = coefficient * d + b
            if abs(d) < tiny:
                d = tiny
            c = b + coefficient / c
            if abs(c) < tiny:
                c = tiny
            d = 1.0 / d
            delta = d * c
            fraction *= delta
            if abs(delta - 1.0) <= epsilon:
                break
        return min(1.0, max(0.0, math.exp(log_factor) * fraction))

    @classmethod
    def _lsb_pair_chi_square(cls, histogram: np.ndarray) -> dict[str, Any]:
        """Compute a classic even/odd value-pair LSB equalisation indicator."""
        even = histogram[0::2].astype(np.float64)
        odd = histogram[1::2].astype(np.float64)
        pair_totals = even + odd
        active = pair_totals > 0
        degrees = int(np.count_nonzero(active))
        statistic = float(np.sum(((even[active] - odd[active]) ** 2) / pair_totals[active])) if degrees else 0.0
        probability = cls._regularized_gamma_q(degrees / 2.0, statistic / 2.0) if degrees else None
        return {
            "chi_square_statistic": round(statistic, 6),
            "degrees_of_freedom": degrees,
            "p_value": round(probability, 8) if probability is not None else None,
            "sample_count": int(histogram.sum()),
            "interpretation": "A high p-value can be consistent with even/odd pair equalisation, including LSB replacement, but natural images can produce similar results. Treat as a screening indicator only.",
        }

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
            "lsb_pair_chi_square": ImagePlugin._lsb_pair_chi_square(histogram),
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
            if not seen_iend:
                warnings.append("PNG IEND end chunk is missing or truncated.")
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

    @staticmethod
    def export_bit_planes(carrier_path: Path, output_dir: Path, include_alpha: bool = False) -> list[Path]:
        """Write grayscale RGB bit planes and optionally the alpha bit planes."""
        carrier_path = Path(carrier_path)
        output_dir = Path(output_dir)
        if not carrier_path.is_file():
            raise FileNotFoundError(f"Image file not found: {carrier_path}")
        output_dir.mkdir(parents=True, exist_ok=True)
        outputs: list[Path] = []
        with Image.open(carrier_path) as source:
            if (source.format or "").lower() not in {"png", "bmp", "jpeg"}:
                raise ValueError("Bit-plane export supports PNG, BMP and JPEG images.")
            if source.width * source.height > ImageCapacityAnalyzer.MAX_IMAGE_PIXELS:
                raise ValueError("Image exceeds the configured pixel analysis limit.")
            mode = "RGBA" if include_alpha and ("A" in source.getbands() or "transparency" in source.info) else "RGB"
            pixels = np.asarray(source.convert(mode), dtype=np.uint8)
        channel_names = ("red", "green", "blue", "alpha") if pixels.shape[2] == 4 else ("red", "green", "blue")
        for channel_index, channel_name in enumerate(channel_names):
            values = pixels[:, :, channel_index]
            for bit in range(8):
                plane = (((values >> bit) & 1) * 255).astype(np.uint8)
                target = output_dir / f"{channel_name}_bit_{bit}.png"
                with exclusive_binary_file(target) as stream:
                    Image.fromarray(plane, mode="L").save(stream, format="PNG")
                outputs.append(target)
        return outputs

    @staticmethod
    def export_lsb_views(
        carrier_path: Path,
        output_dir: Path,
        *,
        include_alpha: bool = False,
        bit_order: str = "both",
    ) -> list[Path]:
        """Export interleaved LSB pixel views and candidate packed byte streams.

        Each channel-order view is exported as a readable black/white PNG. The
        packed stream is also stored as a .bin file for both requested bit
        orders so students can inspect candidate bytes without changing source.
        """
        from ...core.safe_io import exclusive_binary_file

        if bit_order not in {"both", "msb", "lsb"}:
            raise ValueError("bit_order must be 'both', 'msb' or 'lsb'.")
        source_path = Path(carrier_path)
        target_dir = Path(output_dir)
        if not source_path.is_file():
            raise FileNotFoundError(f"Image file not found: {source_path}")
        target_dir.mkdir(parents=True, exist_ok=True)
        outputs: list[Path] = []
        with Image.open(source_path) as source:
            if (source.format or "").lower() not in {"png", "bmp", "jpeg"}:
                raise ValueError("LSB views support PNG, BMP and JPEG images.")
            if source.width * source.height > ImageCapacityAnalyzer.MAX_IMAGE_PIXELS:
                raise ValueError("Image exceeds the configured pixel analysis limit.")
            has_alpha = "A" in source.getbands() or "transparency" in source.info
            mode = "RGBA" if include_alpha and has_alpha else "RGB"
            pixels = np.asarray(source.convert(mode), dtype=np.uint8)
            channel_names = ("RGBA", "BGRA") if mode == "RGBA" else ("RGB", "BGR")
            channel_orders = (("RGB", (0, 1, 2)), ("BGR", (2, 1, 0)))
            if mode == "RGBA":
                channel_orders += (("RGBA", (0, 1, 2, 3)), ("BGRA", (2, 1, 0, 3)))
            orders = ("big", "little") if bit_order == "both" else (("big",) if bit_order == "msb" else ("little",))
            for label, indices in channel_orders:
                stream = pixels[:, :, list(indices)].reshape(-1)
                view = ((stream & 1) * 255).astype(np.uint8).reshape(source.height, source.width * len(indices))
                view_path = target_dir / f"{label.lower()}_lsb_view.png"
                with exclusive_binary_file(view_path) as handle:
                    Image.fromarray(view, mode="L").save(handle, format="PNG")
                outputs.append(view_path)
                for order in orders:
                    packed = np.packbits(stream & 1, bitorder=order).tobytes()
                    stream_path = target_dir / f"{label.lower()}_lsb_{'msb' if order == 'big' else 'lsb'}_bytes.bin"
                    with exclusive_binary_file(stream_path) as handle:
                        handle.write(packed)
                    outputs.append(stream_path)
            # Channel-XOR views are useful for comparing correlated colour
            # planes without altering the source image.
            rgb = pixels[:, :, :3]
            for label, left, right in (("r_xor_g", 0, 1), ("r_xor_b", 0, 2), ("g_xor_b", 1, 2)):
                difference = np.bitwise_xor(rgb[:, :, left], rgb[:, :, right])
                target = target_dir / f"{label}.png"
                with exclusive_binary_file(target) as handle:
                    Image.fromarray(difference, mode="L").save(handle, format="PNG")
                outputs.append(target)
        return outputs

    @staticmethod
    def export_spectrogram(carrier_path: Path, output_path: Path) -> Path:
        """Create a compact grayscale STFT spectrogram for a WAV file."""
        import wave
        from ...core.safe_io import exclusive_binary_file

        with wave.open(str(carrier_path), "rb") as audio:
            channels = audio.getnchannels()
            width = audio.getsampwidth()
            rate = audio.getframerate()
            frames = audio.getnframes()
            if frames * channels * width > 256 * 1024 * 1024:
                raise ValueError("WAV carrier exceeds the 256 MB analysis safety limit.")
            raw = audio.readframes(frames)
        if channels <= 0 or rate <= 0 or width not in (1, 2, 3, 4):
            raise ValueError("Unsupported WAV parameters for spectrogram export.")
        from ...plugins.audio.plugin import AudioPlugin
        samples = AudioPlugin._decode_pcm_samples(raw, width).reshape(frames, channels)[:, 0].astype(np.float64)
        if samples.size < 256:
            raise ValueError("WAV is too short for a useful spectrogram.")
        frame_size = 512
        hop = 128
        window = np.hanning(frame_size)
        columns = []
        for start in range(0, samples.size - frame_size + 1, hop):
            spectrum = np.abs(np.fft.rfft(samples[start:start + frame_size] * window))
            columns.append(20 * np.log10(np.maximum(spectrum, 1e-8)))
        matrix = np.asarray(columns, dtype=np.float64).T
        low, high = np.percentile(matrix, [5, 99])
        scaled = np.clip((matrix - low) / max(1e-9, high - low), 0, 1)
        pixels = np.flipud((scaled * 255).astype(np.uint8))
        target = Path(output_path)
        with exclusive_binary_file(target) as stream:
            Image.fromarray(pixels, mode="L").save(stream, format="PNG")
        return target

    @staticmethod
    def _jpeg_structure(path: Path) -> dict[str, Any]:
        file_size = path.stat().st_size
        with path.open("rb") as stream:
            data = stream.read(min(file_size, 64 * 1024 * 1024 + 1))
        if len(data) < 4 or not data.startswith(b"\xff\xd8"):
            return {"valid_signature": False, "warnings": ["Invalid JPEG SOI marker."]}
        segments: list[dict[str, Any]] = []
        warnings: list[str] = []
        position = 2
        end_of_image: int | None = None
        # Inside scan data FF00 is a stuffed byte, FFD0-FFD7 are restart
        # markers and runs of FF are fill: none of them ends the scan.
        next_marker = re.compile(rb"\xff(?![\x00\xd0-\xd7\xff])")
        while position < len(data):
            if data[position] != 0xFF:
                warnings.append("Unexpected byte outside JPEG marker segment.")
                found = next_marker.search(data, position)
                if found is None:
                    break
                position = found.start()
            while position < len(data) and data[position] == 0xFF:
                position += 1
            if position >= len(data):
                break
            marker = data[position]
            position += 1
            if marker == 0xD9:
                end_of_image = position
                break
            if marker == 0x01 or 0xD0 <= marker <= 0xD7:
                segments.append({"marker": f"0xFF{marker:02X}", "standalone": True})
                continue
            if position + 2 > len(data):
                warnings.append("Truncated JPEG segment length.")
                break
            length = int.from_bytes(data[position:position + 2], "big")
            if length < 2 or position + length > len(data):
                warnings.append("JPEG segment extends beyond the readable file data.")
                break
            name = "SOS" if marker == 0xDA else f"0xFF{marker:02X}"
            segments.append({"marker": name, "offset_bytes": position - 2, "length_bytes": length})
            position += length
            if marker == 0xDA:
                found = next_marker.search(data, position)
                if found is None:
                    break
                position = found.start()
            if len(segments) >= 10_000:
                warnings.append("JPEG segment count exceeded the inspection limit.")
                break
        if end_of_image is None and not warnings:
            warnings.append("JPEG end-of-image marker is missing; the file may be truncated.")
        if file_size > len(data):
            warnings.append("JPEG exceeds the bounded segment-inspection window.")
        trailing = file_size - end_of_image if end_of_image is not None else None
        return {
            "valid_signature": True,
            "segment_count": len(segments),
            "segments": segments,
            "eoi_found": end_of_image is not None,
            "trailing_bytes_after_eoi": trailing,
            "appended_data_detected": bool(trailing),
            "warnings": warnings,
            "note": "Marker segments are walked; entropy-coded image data is not decoded by this structural pass.",
        }

    @staticmethod
    def _generic_image_structure(path: Path, image_format: str, image: Image.Image) -> dict[str, Any]:
        """Container facts for GIF/TIFF/WebP from a bounded structure walk."""
        size = path.stat().st_size
        method, walker = WALKERS[image_format]
        walked = walker(path)
        end = walked["logical_end"]
        result: dict[str, Any] = {
            "valid_signature": True,
            "container_format": image_format,
            "file_size_bytes": size,
            "frame_count": int(getattr(image, "n_frames", 1)),
            "metadata_fields": sorted(str(key) for key in image.info.keys()),
            "structure_check": method,
            "logical_end_offset": end,
            "warnings": list(walked["warnings"]),
        }
        if end is not None:
            with path.open("rb") as stream:
                stream.seek(end)
                tail = False
                while block := stream.read(64 * 1024):
                    if block.strip(b"\x00\t\n\r\x0c "):
                        tail = True
                        break
            result["appended_data_detected"] = tail
            result["trailing_bytes"] = size - end if tail else 0
        result["note"] = "Block/directory boundaries are checked; compressed image data is validated only by decoding."
        return result

    def _frame_analysis(self, image: Image.Image, frames: int) -> dict[str, Any]:
        """Analyse each frame within a frame-count and total-pixel budget."""
        frame_limit = budget("INFOSEC_MAX_IMAGE_FRAMES", 64, 1000)
        pixel_limit = budget("INFOSEC_MAX_IMAGE_FRAME_PIXELS", 100_000_000, 1_000_000_000)
        records: list[dict[str, Any]] = []
        used = 0
        for index in range(min(frames, frame_limit)):
            try:
                image.seek(index)
                used += image.width * image.height
                if used > pixel_limit:
                    break
                frame = image.convert("RGBA" if "A" in image.getbands() or "transparency" in image.info else "RGB")
                scan = self._lsb_stream_scan(frame)
                channels = {}
                for name in frame.getbands():
                    full = self._channel_analysis(frame.getchannel(name))
                    channels[name] = {
                        "mean": full["mean"],
                        "entropy_bits": full["entropy_bits"],
                        "lsb_one_percentage": full["lsb_analysis"]["one_percentage"],
                        "lsb_pair_p_value": full["lsb_pair_chi_square"]["p_value"],
                    }
            except (EOFError, OSError, ValueError):
                break
            hits: set[str] = set()
            pending: list[Any] = [scan]
            while pending:
                value = pending.pop()
                if isinstance(value, dict):
                    hits.update(item["type"] for item in value.get("embedded_signatures", []))
                    pending.extend(value.values())
            records.append({
                "frame_number": index + 1,
                "width": frame.width,
                "height": frame.height,
                "channels": channels,
                "lsb_signature_types": sorted(hits),
                "protected_payload_locator": None,
            })
        image.seek(0)
        return {
            "frames_total": frames,
            "frames_analysed": len(records),
            "frames_skipped": frames - len(records),
            "frame_limit": frame_limit,
            "pixel_limit": pixel_limit,
            "frames": records,
        }

    @staticmethod
    def _lsb_stream_scan(image: Image.Image) -> dict[str, Any]:
        """Scan per-channel and interleaved RGB/BGR/alpha LSB streams."""
        signatures_map = (
            ("IFSPAYLD", b"IFSPAYLD"),
            ("IFSPENC1", b"IFSPENC1"),
            ("PNG", b"\x89PNG\r\n\x1a\n"),
            ("JPEG", b"\xff\xd8\xff"),
            ("PDF", b"%PDF-"),
            ("ZIP", b"PK\x03\x04"),
            ("ELF", b"\x7fELF"),
        )

        def scan(values: np.ndarray, bitorder: str = "big", bit_index: int = 0, limit: int = 2_000_000) -> dict[str, Any]:
            bounded = np.asarray(values, dtype=np.uint8).reshape(-1)[:limit]
            bits = (bounded >> bit_index) & 1
            packed = np.packbits(bits, bitorder=bitorder).tobytes()
            strings = []
            for match in re.finditer(rb"[ -~]{16,}", packed):
                candidate = match.group(0)[:120].decode("ascii", "replace")
                alphanumeric_ratio = sum(character.isalnum() for character in candidate) / max(1, len(candidate))
                if alphanumeric_ratio >= 0.55:
                    strings.append(candidate)
                if len(strings) >= 10:
                    break
            found = [
                {"type": label, "offset_bytes": offset}
                for label, signature in signatures_map
                if (offset := find_stream_signature(packed, signature, label)) >= 0
            ]
            return {
                "scanned_channel_values": int(bounded.size),
                "packed_bytes": len(packed),
                "candidate_printable_strings": strings,
                "embedded_signatures": found,
                "signature_matches": found,
                "marker_matches": [item for item in found if item["type"].startswith("IFSP")],
                "truncated_scan": int(np.asarray(values).size) > bounded.size,
                "bit_order": bitorder,
                "source_bit_index": bit_index,
            }

        channels: dict[str, Any] = {}
        for channel_name in ("R", "G", "B"):
            channels[channel_name] = scan(np.asarray(image.getchannel(channel_name), dtype=np.uint8))

        rgba = np.asarray(image.convert("RGBA"), dtype=np.uint8)
        interleaved: dict[str, Any] = {}
        channel_orders = (
            ("RGB", (0, 1, 2)),
            ("BGR", (2, 1, 0)),
            ("RGBA", (0, 1, 2, 3)),
            ("BGRA", (2, 1, 0, 3)),
        )
        for order, indices in channel_orders:
            if order in {"RGBA", "BGRA"} and not ("A" in image.getbands() or "transparency" in image.info):
                continue
            stream = rgba[:, :, list(indices)].reshape(-1)
            interleaved[order] = {
                "msb_first": scan(stream, "big"),
                "lsb_first": scan(stream, "little"),
            }
            if order in {"RGB", "BGR"}:
                column_stream = np.transpose(rgba[:, :, list(indices)], (1, 0, 2)).reshape(-1)
                interleaved[f"{order}_COLUMN_MAJOR"] = {
                    "msb_first": scan(column_stream, "big"),
                    "lsb_first": scan(column_stream, "little"),
                }

        bit_plane_scans: dict[str, Any] = {}
        for bit_index in range(1, 8):
            per_order: dict[str, Any] = {}
            for order, indices in channel_orders:
                if order in {"RGBA", "BGRA"} and not ("A" in image.getbands() or "transparency" in image.info):
                    continue
                stream = rgba[:, :, list(indices)].reshape(-1)
                per_order[order] = {
                    "msb_first": scan(stream, "big", bit_index=bit_index, limit=250_000),
                    "lsb_first": scan(stream, "little", bit_index=bit_index, limit=250_000),
                }
            bit_plane_scans[f"bit_{bit_index}"] = per_order

        total_hits = sum(
            len(item.get("candidate_printable_strings", [])) + len(item.get("embedded_signatures", []))
            for item in channels.values()
        )
        total_hits += sum(
            len(view.get("candidate_printable_strings", [])) + len(view.get("embedded_signatures", []))
            for group in interleaved.values() for view in group.values()
        )
        for group in bit_plane_scans.values():
            for order_results in group.values():
                total_hits += sum(
                    len(view.get("candidate_printable_strings", [])) + len(view.get("embedded_signatures", []))
                    for view in order_results.values()
                )
        return {
            "channels": channels,
            "interleaved_orders": interleaved,
            "higher_bit_plane_scans": bit_plane_scans,
            "candidate_count": total_hits,
            "note": "Per-channel and interleaved RGB/BGR streams are scanned in row/column order, both bit-packing orders, and source bit planes 0–7 with bounded sampling. Matches are heuristic leads, not proof of concealed data.",
        }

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
                    raise ValueError("The file is not a supported PNG, BMP, JPEG, GIF, TIFF or WebP image.")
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
                payload_capacity = (
                    ImageCapacityAnalyzer.calculate(width, height, image_format)
                    if image_format in {"png", "bmp"} else None
                )
                structure = (
                    self._png_structure(carrier_path) if image_format == "png"
                    else self._bmp_structure(carrier_path) if image_format == "bmp"
                    else self._jpeg_structure(carrier_path) if image_format == "jpeg"
                    else self._generic_image_structure(carrier_path, image_format, image)
                )
                frames = int(getattr(image, "n_frames", 1))
                locator = None
                if image_format in {"png", "bmp"}:
                    rgb = np.asarray(analysis_image.convert("RGB"), dtype=np.uint8).reshape(-1)
                    locator = ImagePayloadProcessor.locate_protected_payload(rgb)
                frame_analysis = self._frame_analysis(image, frames) if frames > 1 else None
                report = {
                    "file_name": carrier_path.name,
                    "protected_payload_locator": locator,
                    "frame_analysis": frame_analysis,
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
                    "lsb_stream_scan": self._lsb_stream_scan(analysis_image),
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
                        *([f"Frame analysis covered {frame_analysis['frames_analysed']} of {frames} frames; {frame_analysis['frames_skipped']} skipped by the frame/pixel budget. Histograms and bit planes above describe frame 1."] if frame_analysis else []),
                        *(["GIF/TIFF/WebP support is read-only; structure checks cover block/directory boundaries, and payload embedding is not provided."] if image_format in {"gif", "tiff", "webp"} else []),
                    ],
                }
                return report
        except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as error:
            try:
                with carrier_path.open("rb") as stream:
                    signature = stream.read(8)
                if signature == self.PNG_SIGNATURE:
                    structure = self._png_structure(carrier_path)
                    structure.setdefault("warnings", []).append(
                        f"Pixel decoding failed; structural inspection was retained: {type(error).__name__}: {error}"
                    )
                    return {
                        "file_name": carrier_path.name,
                        "format": "png",
                        "file_size_bytes": carrier_path.stat().st_size,
                        "structure_analysis": structure,
                        "analysis_notes": [
                            "The PNG could not be fully decoded. Chunk and CRC findings are still reported where readable.",
                            "Pixel, channel and bit-plane analysis is unavailable for this damaged file.",
                        ],
                    }
            except OSError:
                pass
            if isinstance(error, UnidentifiedImageError):
                raise ValueError("The file is not a valid readable image.") from error
            raise ValueError(f"Could not safely read image: {error}") from error

    def embed(self, carrier_path: Path, payload_path: Path, output_path: Path, password: str | None = None) -> Path:
        return embed_with_processor(
            ImagePayloadProcessor,
            carrier_path,
            payload_path,
            output_path,
            password,
            keyed_image_placement=True,
            envelope_version=PayloadCrypto.IMAGE_VERSION,
        )

    def extract(self, carrier_path: Path, output_dir: Path, password: str | None = None, require_encrypted: bool = False, output_name: str | None = None) -> Path:
        return extract_with_processor(
            ImagePayloadProcessor,
            carrier_path,
            output_dir,
            password,
            keyed_image_placement=True,
            require_encrypted=require_encrypted,
            output_name=output_name,
        )
