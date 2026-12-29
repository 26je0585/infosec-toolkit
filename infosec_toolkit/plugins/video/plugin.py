from __future__ import annotations

import hashlib
import hmac
import os
import shutil
import tempfile
import itertools
import re
from itertools import chain
import subprocess
from pathlib import Path
from typing import Any, Iterator

import numpy as np
from PIL import Image

from ...core.audio_forensics import AudioForensicsAnalyzer, noisy_segments
from ...core.media_containers import budget, matroska_structure
from ...core.payload_codec import PayloadCodec
from ...core.payload_crypto import PayloadCrypto, PasswordRequiredError
from ...core.payload_workflow import embed_with_processor, extract_with_processor
from ...core.plugin_interface import BasePlugin
from ...core.safe_io import exclusive_binary_file


class VideoTools:
    """Small, bounded FFmpeg-backed helpers used by the video plugin."""

    MAX_FILE_SIZE = 512 * 1024 * 1024
    MAX_FRAMES = 300_000
    MAX_ANALYSIS_FRAMES = 20_000
    MAX_PIXELS_PER_FRAME = 16_000_000
    MAX_ANALYSIS_PIXELS = 2_000_000_000
    MAX_AUDIO_SECONDS = 600
    AUDIO_WINDOW_SECONDS = 30
    MAX_VIDEO_PAYLOAD_SIZE = 16 * 1024 * 1024
    MAX_FRAME_SAMPLES = 12

    @staticmethod
    def _ffmpeg() -> str:
        try:
            import imageio_ffmpeg
            return imageio_ffmpeg.get_ffmpeg_exe()
        except Exception as error:
            raise RuntimeError(
                "Video support requires the imageio-ffmpeg package and its bundled FFmpeg executable."
            ) from error

    @classmethod
    def _reader(cls, path: Path):
        try:
            import imageio_ffmpeg
        except Exception as error:
            raise RuntimeError("Install imageio-ffmpeg to inspect video files.") from error
        path = Path(path)
        if not path.is_file():
            raise FileNotFoundError(f"Video file not found: {path}")
        if path.stat().st_size > cls.MAX_FILE_SIZE:
            raise ValueError("Video exceeds the 512 MB analysis and payload safety limit.")
        try:
            return imageio_ffmpeg.read_frames(str(path), pix_fmt="rgb24")
        except Exception as error:
            raise ValueError(f"Could not open video: {type(error).__name__}: {error}") from error

    @classmethod
    def probe(cls, path: Path) -> tuple[dict[str, Any], int]:
        import imageio_ffmpeg
        generator = cls._reader(path)
        try:
            metadata = next(generator)
        except Exception as error:
            raise ValueError(f"Could not read video metadata: {type(error).__name__}: {error}") from error
        finally:
            generator.close()
        width, height = metadata.get("size", (0, 0))
        if not width or not height or width * height > cls.MAX_PIXELS_PER_FRAME:
            raise ValueError("Video frame dimensions are invalid or exceed the 16 megapixel safety limit.")
        try:
            frame_count, duration = imageio_ffmpeg.count_frames_and_secs(str(path))
        except Exception as error:
            raise ValueError(f"Could not count video frames: {type(error).__name__}: {error}") from error
        if frame_count <= 0 or frame_count > cls.MAX_FRAMES:
            raise ValueError("Video has no frames or exceeds the 300,000 frame safety limit.")
        fps = float(metadata.get("fps") or (frame_count / duration if duration else 25.0))
        if not np.isfinite(fps) or fps <= 0:
            fps = 25.0
        return {
            "width": int(width),
            "height": int(height),
            "frame_rate_fps": round(fps, 6),
            "duration_seconds": round(float(duration or frame_count / fps), 6),
            "frame_count": int(frame_count),
            "video_codec": str(metadata.get("codec") or "unknown"),
            "ffmpeg_version": str(metadata.get("ffmpeg_version") or "unknown")[:120],
        }, int(frame_count)

    @staticmethod
    def _pack_lsb(values: np.ndarray, bitorder: str = "big") -> bytes:
        bounded = np.asarray(values, dtype=np.uint8).reshape(-1)[:1_000_000]
        return np.packbits(bounded & 1, bitorder=bitorder).tobytes()

    @classmethod
    def _stream_scan(cls, values: np.ndarray, order: str, bitorder: str) -> dict[str, Any]:
        packed = cls._pack_lsb(values, bitorder)
        markers = {
            "IFSPAYLD": b"IFSPAYLD",
            "IFSPENC1": b"IFSPENC1",
            "PDF": b"%PDF-",
            "ZIP": b"PK\x03\x04",
            "PNG": b"\x89PNG\r\n\x1a\n",
        }
        found = [{"marker": label, "offset_bytes": offset} for label, marker in markers.items() if (offset := packed.find(marker)) >= 0]
        strings = [m.group(0).decode("ascii", "replace")[:100] for m in re.finditer(rb"[ -~]{10,}", packed)][:8]
        return {"order": order, "bit_order": bitorder, "scanned_values": min(int(np.asarray(values).size), 1_000_000), "markers": found, "printable_runs": strings}

    @classmethod
    def _container_analysis(cls, path: Path, file_format: str) -> dict[str, Any]:
        size = path.stat().st_size
        boxes: list[dict[str, Any]] = []
        with path.open("rb") as stream:
            if file_format in {"mp4", "mov"}:
                offset = 0
                while offset + 8 <= size and len(boxes) < 500:
                    stream.seek(offset)
                    header = stream.read(16)
                    if len(header) < 8:
                        break
                    box_size = int.from_bytes(header[:4], "big")
                    box_type = header[4:8].decode("ascii", "replace")
                    header_size = 8
                    if box_size == 1 and len(header) >= 16:
                        box_size = int.from_bytes(header[8:16], "big")
                        header_size = 16
                    elif box_size == 0:
                        box_size = size - offset
                    if box_size < header_size or offset + box_size > size:
                        boxes.append({"type": box_type, "offset": offset, "declared_size": box_size, "valid": False})
                        break
                    boxes.append({"type": box_type, "offset": offset, "size_bytes": box_size, "valid": True})
                    offset += box_size
                return {"container": "ISO base media (MP4/MOV)", "top_level_box_count": len(boxes), "top_level_boxes": boxes, "unparsed_tail_bytes": max(0, size - sum(int(x.get("size_bytes", 0)) for x in boxes))}
            if file_format in {"mkv", "webm"}:
                header = stream.read(4096)
                walked = matroska_structure(path)
                end = walked["logical_end"]
                return {"container": "Matroska/WebM EBML", "ebml_signature_valid": header.startswith(b"\x1aE\xdf\xa3"), "header_bytes_available": len(header), "segment_marker_present": b"\x18S\x80g" in header, "logical_end_offset": end, "unparsed_tail_bytes": size - end if end is not None else None, "structure_warnings": walked["warnings"]}
            if file_format == "avi":
                header = stream.read(64)
                return {"container": "RIFF AVI", "riff_signature_valid": header[:4] == b"RIFF", "avi_form_valid": header[8:12] == b"AVI ", "declared_riff_size": int.from_bytes(header[4:8], "little") if len(header) >= 8 else None, "actual_riff_data_size": max(0, size - 8)}
        return {"container": file_format.upper(), "size_bytes": size}

    @classmethod
    def _audio_analysis(cls, path: Path) -> dict[str, Any]:
        limit = budget("INFOSEC_MAX_VIDEO_AUDIO_SECONDS", cls.MAX_AUDIO_SECONDS, 3600)
        command = [
            cls._ffmpeg(), "-hide_banner", "-v", "error", "-i", str(path),
            "-map", "0:a:0", "-vn", "-ac", "1", "-ar", "16000",
            "-t", str(limit + 1), "-f", "s16le", "pipe:1",
        ]
        try:
            completed = subprocess.run(command, capture_output=True, timeout=300, check=False)
        except (OSError, subprocess.TimeoutExpired) as error:
            return {"present": None, "analysis": "unavailable", "note": f"Audio stream inspection failed: {type(error).__name__}."}
        if completed.returncode != 0 or not completed.stdout:
            return {"present": False, "analysis": "no decodable audio stream"}
        raw = completed.stdout[: limit * 32_000]
        samples = np.frombuffer(raw[:len(raw) - (len(raw) % 2)], dtype="<i2").astype(np.int64)
        if samples.size == 0:
            return {"present": True, "analysis": "empty decoded audio stream"}
        truncated = len(completed.stdout) > limit * 32_000
        step = cls.AUDIO_WINDOW_SECONDS * 16_000
        noise: list[dict[str, Any]] = []
        phase: list[dict[str, Any]] = []
        sections: list[dict[str, Any]] = []
        for start in range(0, samples.size, step):
            chunk = samples[start:start + step]
            offset = start / 16000
            details = AudioForensicsAnalyzer.analyze_channel(chunk, 16000, 16)
            noise.extend({**w, "start_seconds": round(offset + w["start_seconds"], 4)} for w in details["windowed_noise_floor"]["windows"])
            phase.extend({**p, "boundary_seconds": round(offset + p["boundary_seconds"], 5)} for p in details["phase_discontinuities"]["possible_reversals"])
            sections.append({"start_seconds": round(offset, 3), "duration_seconds": round(chunk.size / 16000, 3), "crest_factor": details["crest_factor"]})
        seconds = round(samples.size / 16000, 3)
        return {
            "present": True,
            "sample_rate_hz": 16000,
            "channels_analysed": 1,
            "duration_analysed_seconds": seconds,
            "analysed_range_seconds": [0.0, seconds],
            "analysis_limit_seconds": limit,
            "analysis_truncated": truncated,
            "signal_indicators": {
                "sections": sections,
                "windowed_noise_floor": {"window_count": len(noise), "windows": noise[:500], "noisy_segments": noisy_segments(noise)},
                "phase_discontinuities": {"possible_reversals": phase[:100]},
            },
            "note": f"Seconds 0 to {seconds} of the first audio stream were decoded as mono 16 kHz." + (" Audio after this point was not analysed." if truncated else " The whole decoded stream was covered."),
        }

    @classmethod
    def export_sampled_frames(cls, path: Path, output_dir: Path, count: int = 12) -> list[Path]:
        """Export evenly spaced video frames as PNGs for quick visual browsing."""
        if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= 48:
            raise ValueError("Video frame export count must be between 1 and 48.")
        metadata, total_frames = cls.probe(Path(path))
        width, height = metadata["width"], metadata["height"]
        selected = set(np.linspace(0, total_frames - 1, min(count, total_frames), dtype=int).tolist())
        target = Path(output_dir)
        target.mkdir(parents=True, exist_ok=True)
        reader = cls._reader(Path(path))
        written: list[Path] = []
        try:
            next(reader)
            for frame_index, raw_frame in enumerate(reader):
                if frame_index in selected:
                    pixels = np.frombuffer(raw_frame, dtype=np.uint8).reshape(height, width, 3)
                    output = target / f"frame-{frame_index + 1:06d}.png"
                    with exclusive_binary_file(output) as stream:
                        Image.fromarray(pixels).save(stream, format="PNG")
                    written.append(output)
                if frame_index >= max(selected):
                    break
        finally:
            reader.close()
        if not written:
            raise ValueError("No video frames could be exported.")
        return written

    @classmethod
    def analyze(cls, path: Path, file_format: str) -> dict[str, Any]:
        metadata, total_frames = cls.probe(path)
        width, height = metadata["width"], metadata["height"]
        generator = cls._reader(path)
        try:
            stream_meta = next(generator)
            sampled: list[dict[str, Any]] = []
            all_markers: list[dict[str, Any]] = []
            total_lsb_values = 0
            one_bits = 0
            frame_limit = budget("INFOSEC_MAX_VIDEO_FRAMES", cls.MAX_ANALYSIS_FRAMES, cls.MAX_FRAMES)
            pixel_limit = budget("INFOSEC_MAX_VIDEO_PIXELS", cls.MAX_ANALYSIS_PIXELS, 50_000_000_000)
            # At least one frame, unless a single frame is larger than the pixel budget.
            frames_to_scan = min(max(1, min(total_frames, frame_limit)), pixel_limit // (width * height))
            target_frames = set(np.linspace(0, frames_to_scan - 1, min(cls.MAX_FRAME_SAMPLES, frames_to_scan), dtype=int).tolist())
            frame_index = 0
            for raw_frame in itertools.islice(generator, frames_to_scan):
                frame = np.frombuffer(raw_frame, dtype=np.uint8).reshape(height, width, 3)
                # Every frame within the budget gets LSB counting and a marker scan.
                lsb = frame & 1
                total_lsb_values += int(lsb.size)
                one_bits += int(np.count_nonzero(lsb))
                if len(all_markers) < 50:
                    for order, view in (("RGB", frame), ("BGR", frame[:, :, ::-1])):
                        values = view.reshape(-1)[:1_000_000]
                        for bit_order in ("big", "little"):
                            for marker in cls._stream_scan(values, order, bit_order)["markers"]:
                                all_markers.append({"frame_number": frame_index + 1, **marker, "channel_order": order, "bit_order": bit_order})
                if frame_index in target_frames:
                    luma = (0.2126 * frame[:, :, 0] + 0.7152 * frame[:, :, 1] + 0.0722 * frame[:, :, 2]).astype(np.uint8)
                    histogram = np.bincount(luma.reshape(-1), minlength=256).astype(np.float64)
                    probabilities = histogram / max(1, histogram.sum())
                    entropy = float(-np.sum(probabilities[probabilities > 0] * np.log2(probabilities[probabilities > 0])))
                    sampled.append({
                        "frame_number": frame_index + 1,
                        "mean_rgb": [round(float(v), 2) for v in frame.reshape(-1, 3).mean(axis=0)],
                        "std_rgb": [round(float(v), 2) for v in frame.reshape(-1, 3).std(axis=0)],
                        "luma_entropy_bits": round(entropy, 4),
                    })
                frame_index += 1
        finally:
            generator.close()
        audio = cls._audio_analysis(path)
        warnings: list[str] = []
        if not frames_to_scan:
            warnings.append(f"No video frame could be analysed: one {width}x{height} frame exceeds the pixel budget of {pixel_limit:,}.")
        if metadata["frame_rate_fps"] < 1:
            warnings.append("Frame rate is unusually low or could not be measured precisely.")
        container = cls._container_analysis(Path(path), file_format)
        if container.get("unparsed_tail_bytes"):
            warnings.append(f"{container['unparsed_tail_bytes']:,} bytes follow the parsed video container.")
        warnings.extend(container.get("structure_warnings", []))
        if all_markers:
            warnings.append("Recognizable markers were found in analysed frame LSB streams; inspect the frame and offset details.")
        return {
            "file_name": Path(path).name,
            "format": file_format,
            "media_type": "video",
            "file_size_bytes": Path(path).stat().st_size,
            "video": {
                **metadata,
                "container_analysis": container,
                "frames_analysed": frame_index,
                "frames_skipped": max(0, total_frames - frame_index),
                "sampled_frame_count": len(sampled),
                "sampled_frames": sampled,
                "lsb_scan": {
                    "sampled_frame_count": len(sampled),
                    "frames_scanned": frame_index,
                    "values_scanned_for_markers_per_frame": min(1_000_000, width * height * 3),
                    "total_rgb_values_sampled": total_lsb_values,
                    "lsb_one_percentage": round(one_bits / total_lsb_values * 100, 5) if total_lsb_values else None,
                    "marker_matches": all_markers[:50],
                    "channel_orders_tested": ["RGB", "BGR"],
                    "bit_orders_tested": ["big", "little"],
                    "note": "Video frame LSB matches are forensic indicators; compression and natural pixel patterns can create false positives.",
                },
                "payload_capacity_estimate_bytes": max(0, total_frames * (width * height * 3 // 8) - 512),
                "audio_stream": audio,
                "audio_stream_present": bool(audio.get("present")),
                "warnings": warnings,
                "analysis_limits": {
                    "sampled_frames": len(sampled),
                    "maximum_sampled_frames": cls.MAX_FRAME_SAMPLES,
                    "audio_analysis_seconds": audio.get("analysis_limit_seconds", cls.MAX_AUDIO_SECONDS),
                    "frame_limit": frame_limit,
                    "pixel_limit": pixel_limit,
                    "frame_analysis_truncated": frame_index < total_frames,
                    "maximum_file_size_bytes": cls.MAX_FILE_SIZE,
                },
                "notes": [
                    "LSB counts and marker scans cover every analysed frame (marker scan: first 1,000,000 channel values of each); colour statistics are shown for evenly spaced samples.",
                    "The payload capacity estimate assumes three 8-bit colour channels and excludes headers and per-frame alignment overhead.",
                    "Video/audio indicators are descriptive and do not prove concealment or tampering.",
                ],
            },
        }


class VideoFrameProcessor:
    """Lossless FFV1/Matroska frame-LSB payload processor."""

    @staticmethod
    def _has_audio_stream(path: Path) -> bool:
        """Check for one decodable audio frame without loading the full stream."""
        command = [
            VideoTools._ffmpeg(), "-hide_banner", "-v", "error", "-i", str(path),
            "-map", "0:a:0", "-frames:a", "1", "-f", "null", "-",
        ]
        try:
            result = subprocess.run(command, capture_output=True, timeout=20, check=False)
            return result.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    @classmethod
    def _position_key(cls, base_key: bytes, frame_index: int) -> bytes:
        return hmac.new(base_key, b"infosec-video-frame/" + frame_index.to_bytes(8, "big"), hashlib.sha256).digest()

    @staticmethod
    def _frame_bits(frame: np.ndarray) -> np.ndarray:
        return np.unpackbits(np.frombuffer(frame.tobytes(), dtype=np.uint8), bitorder="big")

    @staticmethod
    def _write_sequential(frame: np.ndarray, bits: np.ndarray, cursor: int) -> int:
        flat = frame.reshape(-1)
        count = min(int(flat.size), int(bits.size - cursor))
        if count > 0:
            flat[:count] = (flat[:count] & 0xFE) | bits[cursor:cursor + count]
        return cursor + count

    @staticmethod
    def _read_sequential(frame: np.ndarray, bit_count: int, cursor: int) -> tuple[bytes, int]:
        flat = frame.reshape(-1)
        count = min(max(0, int(flat.size) - cursor), max(0, int(bit_count)))
        bits = (flat[cursor:cursor + count] & 1).astype(np.uint8)
        return np.packbits(bits, bitorder="big").tobytes(), cursor + count

    @classmethod
    def embed(cls, carrier_path: Path, payload_path: Path, output_path: Path, placement_password: str | None = None) -> Path:
        import imageio_ffmpeg
        carrier_path, payload_path, output_path = map(Path, (carrier_path, payload_path, output_path))
        if output_path.suffix.lower() != ".mkv":
            raise ValueError("Lossless video embedding writes Matroska .mkv output using the FFV1 codec.")
        if os.path.lexists(output_path):
            raise FileExistsError(f"Output file already exists: {output_path}")
        if output_path.resolve() == carrier_path.resolve() or output_path.resolve() == payload_path.resolve():
            raise ValueError("Video output must not overwrite the carrier or payload.")
        if payload_path.stat().st_size > VideoTools.MAX_VIDEO_PAYLOAD_SIZE:
            raise ValueError("Video payload exceeds the 16 MB safety limit.")
        package = PayloadCodec.encode(payload_path.name, payload_path.read_bytes())
        package_bits = np.unpackbits(np.frombuffer(package, dtype=np.uint8), bitorder="big")
        encrypted_body = b""
        prefix_bits = package_bits
        position_key: bytes | None = None
        position_version: int | None = None
        if placement_password is not None:
            if payload_path.name != PayloadCrypto.WRAPPED_FILENAME:
                raise ValueError("Keyed video placement requires an encrypted toolkit payload.")
            envelope = PayloadCrypto.inspect_envelope(payload_path.read_bytes())
            filename_bytes = PayloadCodec._validate_filename(payload_path.name)
            prefix_size = PayloadCodec.HEADER.size + len(filename_bytes) + PayloadCrypto.BOOTSTRAP_SIZE
            prefix = package[:prefix_size]
            encrypted_body = package[prefix_size:]
            prefix_bits = np.unpackbits(np.frombuffer(prefix, dtype=np.uint8), bitorder="big")
            position_key = PayloadCrypto.derive_position_key(placement_password, envelope["salt"], envelope["version"])
            position_version = envelope["version"]

        meta, frame_count = VideoTools.probe(carrier_path)
        width, height = meta["width"], meta["height"]
        frame_values = width * height * 3
        if prefix_bits.size > frame_values:
            raise ValueError("The first video frame is too small to hold the payload header.")
        if placement_password is None:
            capacity_bits = frame_count * frame_values
            if package_bits.size > capacity_bits:
                raise ValueError(f"Insufficient video capacity: package requires {len(package_bits) // 8:,} bytes.")
        else:
            first_blocks = (frame_values - int(prefix_bits.size)) // 8
            later_blocks = frame_values // 8
            capacity_bytes = first_blocks + max(0, frame_count - 1) * later_blocks
            if len(encrypted_body) > capacity_bytes:
                raise ValueError("Insufficient video capacity for the encrypted payload.")

        output_path.parent.mkdir(parents=True, exist_ok=True)
        reader = VideoTools._reader(carrier_path)
        writer = None
        staging = tempfile.TemporaryDirectory(prefix="infosec-video-out-")
        staged = Path(staging.name) / "output.mkv"
        try:
            input_meta = next(reader)
            writer_options = {
                "pix_fmt_in": "rgb24",
                "pix_fmt_out": "bgr0",
                "fps": float(meta["frame_rate_fps"]),
                "codec": "ffv1",
                "macro_block_size": 1,
                "output_params": ["-level", "3"],
                "ffmpeg_log_level": "error",
            }
            if cls._has_audio_stream(carrier_path):
                writer_options["audio_path"] = str(carrier_path)
                writer_options["audio_codec"] = "flac"
            writer = imageio_ffmpeg.write_frames(str(staged), (width, height), **writer_options)
            writer.send(None)
            sequential_cursor = 0
            body_cursor = 0
            for frame_index, raw_frame in enumerate(reader):
                if frame_index >= frame_count:
                    break
                frame = np.frombuffer(raw_frame, dtype=np.uint8).reshape(height, width, 3).copy()
                if placement_password is None:
                    sequential_cursor = cls._write_sequential(frame, package_bits, sequential_cursor)
                else:
                    flat = frame.reshape(-1)
                    if frame_index == 0:
                        flat[:prefix_bits.size] = (flat[:prefix_bits.size] & 0xFE) | prefix_bits
                        block_count = max(0, (flat.size - prefix_bits.size) // 8)
                        start = prefix_bits.size
                    else:
                        block_count = flat.size // 8
                        start = 0
                    chunk_count = min(len(encrypted_body) - body_cursor, block_count)
                    if chunk_count > 0:
                        chunk = encrypted_body[body_cursor:body_cursor + chunk_count]
                        bits = np.unpackbits(np.frombuffer(chunk, dtype=np.uint8), bitorder="big").reshape(-1, 8)
                        indices = PayloadCrypto.position_indices(
                            chunk_count, block_count,
                            cls._position_key(position_key, frame_index),
                            position_version,
                        )
                        channel_blocks = flat[start:start + block_count * 8].reshape(block_count, 8)
                        selected_blocks = channel_blocks[indices]
                        selected_blocks = (selected_blocks & 0xFE) | bits
                        channel_blocks[indices] = selected_blocks
                        body_cursor += chunk_count
                writer.send(frame.tobytes())
            if placement_password is None and sequential_cursor < package_bits.size:
                raise ValueError("Video ended before the complete payload could be written.")
            if placement_password is not None and body_cursor < len(encrypted_body):
                raise ValueError("Video ended before the encrypted payload could be written.")
            writer.close()
            writer = None
            with staged.open("rb") as source, exclusive_binary_file(output_path) as destination:
                shutil.copyfileobj(source, destination)
            return output_path
        except Exception:
            if writer is not None:
                try:
                    writer.close()
                except Exception:
                    pass
            raise
        finally:
            reader.close()
            staging.cleanup()

    @classmethod
    def extract(cls, carrier_path: Path, output_dir: Path, placement_password: str | None = None) -> Path:
        import imageio_ffmpeg
        carrier_path = Path(carrier_path)
        output_dir = Path(output_dir)
        meta, frame_count = VideoTools.probe(carrier_path)
        width, height = meta["width"], meta["height"]
        frame_values = width * height * 3
        reader = VideoTools._reader(carrier_path)
        try:
            _stream_meta = next(reader)
            first_raw = next(reader)
            first_frame = np.frombuffer(first_raw, dtype=np.uint8).reshape(height, width, 3)
            header_size = PayloadCodec.HEADER.size
            header_raw, cursor = cls._read_sequential(first_frame, header_size * 8, 0)
            if header_raw[:len(PayloadCodec.MAGIC)] != PayloadCodec.MAGIC:
                raise ValueError("No supported payload package was found in this video.")
            header_info = PayloadCodec.inspect_header(header_raw)
            filename_size = header_info["filename_size"]
            payload_size = header_info["payload_size"]
            package_size = header_info["package_size"]
            if payload_size > VideoTools.MAX_VIDEO_PAYLOAD_SIZE + 1024:
                raise ValueError("Video payload exceeds the 16 MB extraction safety limit.")
            name_raw, cursor = cls._read_sequential(first_frame, filename_size * 8, cursor)
            filename = name_raw.decode("utf-8")
            PayloadCodec._validate_filename(filename)
            is_encrypted_wrapper = filename == PayloadCrypto.WRAPPED_FILENAME
            if not is_encrypted_wrapper:
                package = bytearray(header_raw + name_raw)
                remaining = package_size - len(package)
                # Use the unused first-frame bits followed by all subsequent frames.
                for frame_index, raw in enumerate(chain((first_raw,), reader)):
                    if frame_index == 0:
                        frame = first_frame
                        offset = cursor
                    else:
                        frame = np.frombuffer(raw, dtype=np.uint8).reshape(height, width, 3)
                        offset = 0
                    if remaining <= 0:
                        break
                    flat = frame.reshape(-1)
                    count = min(flat.size - offset, remaining * 8)
                    count -= count % 8
                    bits = (flat[offset:offset + count] & 1).astype(np.uint8)
                    recovered = np.packbits(bits, bitorder="big").tobytes()
                    take = min(len(recovered), remaining)
                    package.extend(recovered[:take])
                    remaining -= take
                if remaining:
                    raise ValueError("Video payload is truncated.")
                decoded = PayloadCodec.decode(bytes(package))
                output_dir.mkdir(parents=True, exist_ok=True)
                output_path = output_dir / decoded["filename"]
                with exclusive_binary_file(output_path) as stream:
                    stream.write(decoded["payload"])
                return output_path

            # Encrypted wrapper header, salt and nonce are sequential in frame 1.
            bootstrap_size = PayloadCrypto.BOOTSTRAP_SIZE
            bootstrap_raw, prefix_cursor = cls._read_sequential(first_frame, bootstrap_size * 8, cursor)
            envelope_header = bootstrap_raw[:PayloadCrypto.HEADER.size]
            envelope_info = PayloadCrypto.inspect_header(envelope_header)
            salt_start = PayloadCrypto.HEADER.size
            salt = bootstrap_raw[salt_start:salt_start + PayloadCrypto.SALT_SIZE]
            nonce = bootstrap_raw[salt_start + PayloadCrypto.SALT_SIZE:salt_start + PayloadCrypto.SALT_SIZE + PayloadCrypto.NONCE_SIZE]
            envelope_prefix = envelope_header + salt + nonce
            if placement_password is None:
                raise PasswordRequiredError("This video contains a password-protected payload.")
            position_key = PayloadCrypto.derive_position_key(placement_password, salt, envelope_info["version"])
            package = bytearray(header_raw + name_raw + envelope_prefix)
            remaining_body = payload_size - bootstrap_size
            body = bytearray()
            for frame_index, raw in enumerate(chain((first_raw,), reader)):
                if remaining_body <= 0:
                    break
                frame = first_frame if frame_index == 0 else np.frombuffer(raw, dtype=np.uint8).reshape(height, width, 3)
                flat = frame.reshape(-1)
                if frame_index == 0:
                    start = prefix_cursor
                    block_count = max(0, (flat.size - start) // 8)
                else:
                    start = 0
                    block_count = flat.size // 8
                chunk_count = min(remaining_body, block_count)
                if chunk_count <= 0:
                    continue
                indices = PayloadCrypto.position_indices(
                    chunk_count, block_count,
                    cls._position_key(position_key, frame_index),
                    envelope_info["version"],
                )
                channel_blocks = flat[start:start + block_count * 8].reshape(block_count, 8)
                bits = (channel_blocks[indices] & 1).astype(np.uint8).reshape(-1)
                chunk = np.packbits(bits, bitorder="big").tobytes()
                body.extend(chunk)
                remaining_body -= chunk_count
            if remaining_body:
                raise ValueError("Encrypted video payload is truncated.")
            envelope = bytes(envelope_prefix + body[:payload_size - bootstrap_size])
            # Return the wrapper: the shared workflow decrypts it and can tell it was encrypted.
            output_dir.mkdir(parents=True, exist_ok=True)
            output_path = output_dir / PayloadCrypto.WRAPPED_FILENAME
            with exclusive_binary_file(output_path) as stream:
                stream.write(envelope)
            return output_path
        except StopIteration as error:
            raise ValueError("Video contains no decodable frames.") from error
        finally:
            reader.close()


class VideoPlugin(BasePlugin):
    """Forensic analysis and lossless frame-LSB payload operations for video."""

    @property
    def name(self) -> str:
        return "Video Plugin"

    @property
    def supported_formats(self) -> tuple[str, ...]:
        return ("mp4", "mov", "mkv", "webm", "avi")

    @property
    def payload_formats(self) -> tuple[str, ...]:
        return self.supported_formats

    def detect_format(self, carrier_path: Path) -> str | None:
        try:
            with Path(carrier_path).open("rb") as stream:
                header = stream.read(16)
            suffix = Path(carrier_path).suffix.lower()
            if len(header) >= 12 and header[4:8] == b"ftyp":
                return "mov" if header[8:12] == b"qt  " or suffix == ".mov" else "mp4"
            if header.startswith(b"\x1aE\xdf\xa3"):
                with Path(carrier_path).open("rb") as stream:
                    ebml_prefix = stream.read(64 * 1024)
                return "webm" if b"webm" in ebml_prefix.lower() else "mkv"
            if header[:4] == b"RIFF" and header[8:12] == b"AVI ":
                return "avi"
        except OSError:
            return None
        return None

    def export_sampled_frames(self, carrier_path: Path, output_dir: Path, count: int = 12) -> list[Path]:
        return VideoTools.export_sampled_frames(carrier_path, output_dir, count=count)

    def analyze(self, carrier_path: Path) -> dict[str, Any]:
        detected = self.detect_format(carrier_path)
        if not detected:
            raise ValueError("The file is not a supported MP4, MOV, MKV, WebM or AVI video.")
        return VideoTools.analyze(Path(carrier_path), detected)

    def embed(self, carrier_path: Path, payload_path: Path, output_path: Path, password: str | None = None) -> Path:
        return embed_with_processor(
            VideoFrameProcessor, carrier_path, payload_path, output_path, password,
            keyed_image_placement=True,
        )

    def extract(self, carrier_path: Path, output_dir: Path, password: str | None = None, require_encrypted: bool = False, output_name: str | None = None) -> Path:
        extracted = extract_with_processor(
            VideoFrameProcessor, carrier_path, output_dir, password,
            keyed_image_placement=True,
            require_encrypted=require_encrypted,
            output_name=output_name,
        )
        return extracted

    @staticmethod
    def verify_reencode(original_embedded: Path, reencoded: Path, output_dir: Path, password: str | None = None) -> dict[str, Any]:
        from ...core.payload_processor import PayloadProcessor
        import tempfile
        import hashlib
        with tempfile.TemporaryDirectory(prefix="infosec-video-check-") as first, tempfile.TemporaryDirectory(prefix="infosec-video-check-") as second:
            try:
                first_path = PayloadProcessor.extract(original_embedded, Path(first), password=password)
                first_digest = hashlib.sha256(first_path.read_bytes()).hexdigest()
            except Exception as error:
                return {
                    "survived_lossy_reencode": False,
                    "stage": "original_extraction",
                    "error": f"{type(error).__name__}: {error}",
                    "interpretation": "Could not establish a valid payload from the original embedded video; no re-encode comparison was possible.",
                }
            try:
                second_path = PayloadProcessor.extract(reencoded, Path(second), password=password)
                second_digest = hashlib.sha256(second_path.read_bytes()).hexdigest()
                survived = first_digest == second_digest
                error_text = None
            except Exception as error:
                second_digest = None
                survived = False
                error_text = f"{type(error).__name__}: {error}"
        return {
            "original_payload_sha256": first_digest,
            "reencoded_payload_sha256": second_digest,
            "survived_lossy_reencode": survived,
            "reencoded_extraction_error": error_text,
            "interpretation": "Lossy re-encoding commonly changes frame pixel values and may destroy LSB payloads. This result applies only to the supplied pair of files.",
        }
