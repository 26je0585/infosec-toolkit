from __future__ import annotations

import wave
import struct
from pathlib import Path
from typing import Any

import numpy as np

from ...core.audio_forensics import AudioForensicsAnalyzer
from ...core.audio_payload import AudioPayloadProcessor
from ...core.payload_workflow import embed_with_processor, extract_with_processor
from ...core.plugin_interface import BasePlugin


class AudioPlugin(BasePlugin):
    """Forensic analysis and payload processing for integer-PCM WAV files."""

    # A 100k-frame cap keeps signal arrays and pairwise FFT comparisons bounded.
    # File duration and metadata still describe the complete recording.
    MAX_ANALYSIS_FRAMES = 100_000
    MAX_ANALYSIS_CHANNELS = 8

    @property
    def name(self) -> str:
        return "Audio Plugin"

    @property
    def supported_formats(self) -> tuple[str, ...]:
        return ("wav",)

    def detect_format(self, carrier_path: Path) -> str | None:
        try:
            with Path(carrier_path).open("rb") as stream:
                header = stream.read(12)
            return "wav" if header[:4] == b"RIFF" and header[8:12] == b"WAVE" else None
        except OSError:
            return None

    @staticmethod
    def _decode_pcm_samples(raw_audio: bytes, sample_width_bytes: int) -> np.ndarray:
        if sample_width_bytes == 1:
            return np.frombuffer(raw_audio, dtype=np.uint8).astype(np.int16) - 128
        if sample_width_bytes == 2:
            return np.frombuffer(raw_audio, dtype="<i2").astype(np.int64)
        if sample_width_bytes == 3:
            byte_values = np.frombuffer(raw_audio, dtype=np.uint8)
            if byte_values.size % 3:
                raise ValueError("Incomplete 24-bit PCM sample data.")
            triplets = byte_values.reshape(-1, 3).astype(np.int64)
            samples = triplets[:, 0] | (triplets[:, 1] << 8) | (triplets[:, 2] << 16)
            negative = (samples & 0x800000) != 0
            samples[negative] -= 1 << 24
            return samples
        if sample_width_bytes == 4:
            return np.frombuffer(raw_audio, dtype="<i4").astype(np.int64)
        raise ValueError("Unsupported PCM sample width.")

    @staticmethod
    def _lsb_stream_scan(raw_channel_bytes: np.ndarray, bitorder: str = "big") -> dict[str, Any]:
        """Scan a bounded packed audio LSB stream for readable text/signatures."""
        low_bytes = np.asarray(raw_channel_bytes, dtype=np.uint8)
        scan_limit = min(int(low_bytes.size), 2_000_000)
        bits = (low_bytes[:scan_limit] & 1).astype(np.uint8)
        packed = np.packbits(bits, bitorder=bitorder).tobytes()
        import re

        printable = [match.group(0)[:160].decode("ascii", "replace")
                     for match in re.finditer(rb"[ -~]{8,}", packed)]
        signatures = {
            "IFSPAYLD": b"IFSPAYLD",
            "IFSPENC1": b"IFSPENC1",
            "PDF": b"%PDF-",
            "ZIP": b"PK\x03\x04",
            "PNG": b"\x89PNG\r\n\x1a\n",
            "JPEG": b"\xff\xd8\xff",
            "ELF": b"\x7fELF",
        }
        matches: list[dict[str, Any]] = []
        for label, marker in signatures.items():
            offset = packed.find(marker)
            if offset >= 0:
                matches.append({"signature": label, "packed_byte_offset": offset})
        return {
            "sample_bits_scanned": scan_limit,
            "packed_bytes_scanned": len(packed),
            "printable_runs": printable[:20],
            "signature_matches": matches,
            "truncated_scan": int(low_bytes.size) > scan_limit,
            "bit_order": bitorder,
            "note": "LSB stream matches are heuristic indicators and may occur naturally.",
        }

    @staticmethod
    def _lsb_analysis(raw_channel_bytes: np.ndarray) -> dict[str, Any]:
        """Inspect the actual least-significant bit of each little-endian sample."""
        low_bytes = np.asarray(raw_channel_bytes, dtype=np.uint8)
        bits = low_bytes & 1
        total = int(bits.size)
        ones = int(bits.sum())
        transitions = int(np.count_nonzero(bits[1:] != bits[:-1])) if total > 1 else 0
        return {
            "sample_count": total,
            "zero_bits": total - ones,
            "one_bits": ones,
            "one_percentage": round(ones / total * 100, 5) if total else 0.0,
            "adjacent_transitions": transitions,
            "transition_rate": round(transitions / max(1, total - 1), 7),
            "interpretation": (
                "LSB distribution is a screening measurement. Natural audio can also "
                "produce unusual values; it is not proof of steganography."
            ),
        }

    @staticmethod
    def _autocorrelation_indicators(samples: np.ndarray, sample_rate_hz: int) -> dict[str, Any]:
        """Search original-rate windows for short and longer repeated-signal lags."""
        values = np.asarray(samples, dtype=np.float64)
        if values.size < 64 or not np.any(values):
            return {
                "method": "windowed FFT-based normalized autocorrelation",
                "possible_repetition_lag_ms": None,
                "normalized_peak": None,
                "window_count": 0,
                "note": "Not enough non-silent samples for a stable estimate.",
            }

        window_size = min(values.size, max(256, min(int(sample_rate_hz * 1.25), 262_144)))
        if window_size < max(64, int(sample_rate_hz * 0.05)):
            window_size = values.size
        hop = max(window_size, int(sample_rate_hz * 0.75))
        starts = list(range(0, max(1, values.size - window_size + 1), hop))
        if not starts:
            starts = [0]
        if len(starts) > 40:
            selection = np.linspace(0, len(starts) - 1, 40, dtype=np.int64)
            starts = [starts[int(index)] for index in selection]

        minimum_lag = max(1, int(round(sample_rate_hz * 0.0005)))
        best_peak: float | None = None
        best_lag: int | None = None
        best_time: float | None = None
        candidates: list[dict[str, float]] = []
        for start in starts:
            segment = values[start:start + window_size]
            if segment.size < 64:
                continue
            segment = segment - float(np.mean(segment))
            if float(np.std(segment)) == 0:
                continue
            fft_size = 1 << (2 * segment.size - 1).bit_length()
            spectrum = np.fft.rfft(segment, n=fft_size)
            correlation = np.fft.irfft(spectrum * np.conjugate(spectrum), n=fft_size)[:segment.size]
            if correlation[0] <= 0:
                continue
            normalized = correlation / correlation[0]
            maximum_lag = min(segment.size - 2, int(round(sample_rate_hz * 0.5)))
            if maximum_lag <= minimum_lag:
                continue
            search = normalized[minimum_lag:maximum_lag + 1]
            local_peaks = np.flatnonzero(
                (search[1:-1] >= search[:-2]) & (search[1:-1] > search[2:])
            ) + 1
            if local_peaks.size == 0:
                local_peaks = np.array([int(np.argmax(search))], dtype=np.int64)
            ranked = sorted(local_peaks.tolist(), key=lambda index: float(search[index]), reverse=True)[:5]
            for peak_index in ranked:
                peak_value = float(search[peak_index])
                lag = minimum_lag + int(peak_index)
                candidates.append({
                    "lag_ms": round(lag / sample_rate_hz * 1000, 4),
                    "normalized_peak": round(peak_value, 7),
                    "window_start_seconds": round(start / sample_rate_hz, 4),
                })
                if best_peak is None or peak_value > best_peak:
                    best_peak = peak_value
                    best_lag = lag
                    best_time = start / sample_rate_hz

        candidates.sort(key=lambda item: item["normalized_peak"], reverse=True)
        return {
            "method": "windowed FFT-based normalized autocorrelation at original sample rate",
            "search_lag_range_ms": [round(minimum_lag / sample_rate_hz * 1000, 4), 500.0],
            "possible_repetition_lag_ms": round(best_lag / sample_rate_hz * 1000, 4) if best_lag else None,
            "normalized_peak": round(best_peak, 7) if best_peak is not None else None,
            "window_start_seconds": round(best_time, 4) if best_time is not None else None,
            "window_count": len(starts),
            "candidate_peaks": candidates[:20],
            "note": "Autocorrelation finds repeated structure, including echoes and musical periodicity. A peak is an indicator, not proof of an echo or hidden data.",
        }

    @staticmethod
    def _riff_chunk_analysis(carrier_path: Path) -> dict[str, Any]:
        """List RIFF chunks and decode common LIST/INFO and Broadcast-WAV fields."""
        chunks: list[dict[str, Any]] = []
        info: dict[str, str] = {}
        broadcast: dict[str, Any] = {}
        unknown: list[str] = []
        file_size = carrier_path.stat().st_size
        with carrier_path.open("rb") as stream:
            header = stream.read(12)
            if len(header) != 12 or header[:4] != b"RIFF" or header[8:12] != b"WAVE":
                return {"checked": False, "note": "Not a RIFF/WAVE container."}
            declared_end = min(file_size, int.from_bytes(header[4:8], "little") + 8)
            known = {b"fmt ", b"data", b"LIST", b"bext", b"fact", b"cue ", b"smpl", b"JUNK", b"PAD "}
            offset = 12
            while offset + 8 <= declared_end and len(chunks) < 10_000:
                stream.seek(offset)
                chunk_header = stream.read(8)
                if len(chunk_header) < 8:
                    break
                chunk_id = chunk_header[:4]
                size = int.from_bytes(chunk_header[4:8], "little")
                data_offset = offset + 8
                chunk_end = data_offset + size
                if chunk_end > declared_end:
                    chunks.append({"id": chunk_id.decode("ascii", "replace"), "size_bytes": size, "truncated": True})
                    break
                chunks.append({"id": chunk_id.decode("ascii", "replace"), "size_bytes": size, "offset_bytes": offset, "truncated": False})
                if chunk_id not in known:
                    unknown.append(chunk_id.decode("ascii", "replace"))
                if chunk_id == b"LIST" and size <= 2 * 1024 * 1024:
                    stream.seek(data_offset)
                    payload = stream.read(size)
                    if payload[:4] == b"INFO":
                        cursor = 4
                        while cursor + 8 <= len(payload):
                            item_id = payload[cursor:cursor + 4]
                            item_size = int.from_bytes(payload[cursor + 4:cursor + 8], "little")
                            value_start = cursor + 8
                            value_end = min(len(payload), value_start + item_size)
                            value = payload[value_start:value_end].rstrip(b"\x00").decode("utf-8", "replace")
                            info[item_id.decode("ascii", "replace")] = value[:2000]
                            cursor = value_start + item_size + (item_size & 1)
                elif chunk_id == b"bext" and size <= 1_000_000:
                    stream.seek(data_offset)
                    payload = stream.read(size)
                    def field(start: int, end: int) -> str:
                        return payload[start:min(end, len(payload))].split(b"\x00", 1)[0].decode("utf-8", "replace").strip()
                    broadcast = {
                        "description": field(0, 256),
                        "originator": field(256, 288),
                        "originator_reference": field(288, 320),
                        "origination_date": field(320, 330),
                        "origination_time": field(330, 338),
                        "time_reference_low": int.from_bytes(payload[338:342], "little") if len(payload) >= 342 else None,
                        "time_reference_high": int.from_bytes(payload[342:346], "little") if len(payload) >= 346 else None,
                        "version": int.from_bytes(payload[346:348], "little") if len(payload) >= 348 else None,
                    }
                offset = chunk_end + (size & 1)
        return {
            "checked": True,
            "chunks": chunks,
            "chunk_count": len(chunks),
            "list_info_metadata": info,
            "broadcast_wave_metadata": broadcast,
            "unknown_chunk_ids": sorted(set(unknown)),
            "declared_riff_end_bytes": declared_end,
            "actual_file_size_bytes": file_size,
            "trailing_bytes_after_riff": max(0, file_size - declared_end),
            "note": "Unknown RIFF chunks are listed but not executed or interpreted.",
        }

    @staticmethod
    def _channel_relationships(samples_by_frame: np.ndarray, sample_rate_hz: int) -> dict[str, Any]:
        if samples_by_frame.shape[1] < 2:
            return {"available": False, "note": "Channel comparison requires stereo or multichannel audio."}
        matrix = samples_by_frame.astype(np.float64)
        step = max(1, int(np.ceil(matrix.shape[0] / 100_000)))
        if step > 1:
            matrix = matrix[::step][:100_000]
        effective_sample_rate = sample_rate_hz / step
        results: dict[str, Any] = {
            "available": True,
            "pairs": [],
            "analysis_sampling_step": step,
            "effective_sample_rate_hz": round(effective_sample_rate, 5),
        }
        for left in range(matrix.shape[1]):
            for right in range(left + 1, matrix.shape[1]):
                a, b = matrix[:, left], matrix[:, right]
                correlation = float(np.corrcoef(a, b)[0, 1]) if np.std(a) and np.std(b) else None
                phase_delay_samples = None
                cross_correlation_peak = None
                centered_a = a - float(np.mean(a))
                centered_b = b - float(np.mean(b))
                if np.any(centered_a) and np.any(centered_b) and centered_a.size >= 32:
                    fft_size = 1 << (2 * centered_a.size - 1).bit_length()
                    cross = np.fft.irfft(
                        np.fft.rfft(centered_a, n=fft_size)
                        * np.conjugate(np.fft.rfft(centered_b, n=fft_size)),
                        n=fft_size,
                    )
                    max_lag = min(centered_a.size - 1, 2048)
                    lags = np.concatenate((cross[-max_lag:], cross[:max_lag + 1]))
                    lag_values = np.arange(-max_lag, max_lag + 1)
                    norm = float(np.sqrt(np.sum(centered_a ** 2) * np.sum(centered_b ** 2)))
                    if norm > 0 and lags.size:
                        peak_index = int(np.argmax(np.abs(lags)))
                        phase_delay_samples = int(lag_values[peak_index])
                        cross_correlation_peak = float(lags[peak_index] / norm)
                results["pairs"].append({
                    "channel_a": left + 1,
                    "channel_b": right + 1,
                    "correlation": round(correlation, 7) if correlation is not None and np.isfinite(correlation) else None,
                    "estimated_relative_delay_samples": phase_delay_samples,
                    "normalized_cross_correlation_peak": round(cross_correlation_peak, 7) if cross_correlation_peak is not None else None,
                    "estimated_relative_delay_ms": round(phase_delay_samples / effective_sample_rate * 1000, 5) if phase_delay_samples is not None else None,
                    "relationship": (
                        "strongly similar" if correlation is not None and correlation > 0.8
                        else "strongly opposite" if correlation is not None and correlation < -0.8
                        else "weak or moderate correlation" if correlation is not None
                        else "constant channel; correlation unavailable"
                    ),
                })
        return results

    def _analyze_channel(
        self,
        channel_samples: np.ndarray,
        raw_sample_low_bytes: np.ndarray,
        sample_rate_hz: int,
        sample_width_bits: int,
    ) -> dict[str, Any]:
        samples = channel_samples.astype(np.int64)
        samples_float = samples.astype(np.float64)
        sample_count = int(samples.size)
        if sample_count == 0:
            raise ValueError("Audio channel contains no samples.")

        minimum_value = int(np.min(samples))
        maximum_value = int(np.max(samples))
        mean_amplitude = float(np.mean(samples_float))
        rms_amplitude = float(np.sqrt(np.mean(samples_float ** 2)))
        peak_amplitude = int(np.max(np.abs(samples)))
        maximum_possible_amplitude = 1 << (sample_width_bits - 1)
        normalized_peak = peak_amplitude / maximum_possible_amplitude
        zero_count = int(np.count_nonzero(samples == 0))
        full_scale_count = int(np.count_nonzero(
            (samples == -maximum_possible_amplitude)
            | (samples == maximum_possible_amplitude - 1)
        ))
        zero_crossings = int(np.count_nonzero(np.signbit(samples[1:]) != np.signbit(samples[:-1]))) if sample_count > 1 else 0
        zero_crossing_rate = zero_crossings / max(1, sample_count - 1)

        dominant_frequency_hz = None
        spectral_centroid_hz = None
        spectral_rolloff_85_hz = None
        band_energy_percent = {"below_250_hz": 0.0, "250_to_2000_hz": 0.0, "2000_hz_and_above": 0.0}
        spectral_flatness = 0.0
        if sample_count >= 2 and np.any(samples_float):
            centered = samples_float - mean_amplitude
            window = np.hanning(sample_count)
            magnitudes = np.abs(np.fft.rfft(centered * window))
            frequencies = np.fft.rfftfreq(sample_count, d=1.0 / sample_rate_hz)
            positive_frequencies = frequencies[1:]
            positive_magnitudes = magnitudes[1:]
            total_magnitude = float(positive_magnitudes.sum())
            if positive_magnitudes.size and total_magnitude > 0:
                dominant_frequency_hz = float(positive_frequencies[int(np.argmax(positive_magnitudes))])
                spectral_centroid_hz = float(np.sum(positive_frequencies * positive_magnitudes) / total_magnitude)
                cumulative = np.cumsum(positive_magnitudes)
                rolloff_index = min(int(np.searchsorted(cumulative, total_magnitude * 0.85)), positive_frequencies.size - 1)
                spectral_rolloff_85_hz = float(positive_frequencies[rolloff_index])
                power = positive_magnitudes ** 2
                if np.sum(power) > 0:
                    epsilon = np.finfo(np.float64).tiny
                    spectral_flatness = float(np.exp(np.mean(np.log(np.maximum(power, epsilon)))) / np.mean(power))
                    total_power = float(power.sum())
                    bands = {
                        "below_250_hz": positive_frequencies < 250,
                        "250_to_2000_hz": (positive_frequencies >= 250) & (positive_frequencies < 2000),
                        "2000_hz_and_above": positive_frequencies >= 2000,
                    }
                    band_energy_percent = {
                        name: float(power[mask].sum() / total_power * 100)
                        for name, mask in bands.items()
                    }

        forensic = AudioForensicsAnalyzer.analyze_channel(samples, sample_rate_hz, sample_width_bits)
        return {
            "sample_count": sample_count,
            "minimum_sample_value": minimum_value,
            "maximum_sample_value": maximum_value,
            "mean_amplitude": round(mean_amplitude, 5),
            "rms_amplitude": round(rms_amplitude, 5),
            "peak_amplitude": peak_amplitude,
            "normalized_peak_amplitude": round(normalized_peak, 7),
            "exact_zero_sample_count": zero_count,
            "exact_zero_sample_percentage": round(zero_count / sample_count * 100, 5),
            "samples_at_full_scale": full_scale_count,
            "zero_crossings": zero_crossings,
            "zero_crossing_rate": round(zero_crossing_rate, 7),
            "dominant_frequency_hz": round(dominant_frequency_hz, 4) if dominant_frequency_hz is not None else None,
            "spectral_centroid_hz": round(spectral_centroid_hz, 4) if spectral_centroid_hz is not None else None,
            "spectral_rolloff_85_percent_hz": round(spectral_rolloff_85_hz, 4) if spectral_rolloff_85_hz is not None else None,
            "frequency_band_energy_percent": {k: round(v, 5) for k, v in band_energy_percent.items()},
            "spectral_flatness": round(spectral_flatness, 8),
            "lsb_analysis": self._lsb_analysis(raw_sample_low_bytes),
            "lsb_stream_scan": self._lsb_stream_scan(raw_sample_low_bytes),
            "additional_forensics": forensic,
            "autocorrelation": self._autocorrelation_indicators(samples, sample_rate_hz),
        }

    @staticmethod
    def export_spectrogram(carrier_path: Path, output_path: Path) -> Path:
        """Export a bounded, compact grayscale spectrogram for a PCM WAV file."""
        import wave
        from PIL import Image
        from ...core.safe_io import exclusive_binary_file

        with wave.open(str(carrier_path), "rb") as audio:
            channels, width, rate, frames = audio.getnchannels(), audio.getsampwidth(), audio.getframerate(), audio.getnframes()
            if frames <= 0 or channels <= 0 or rate <= 0 or width not in (1, 2, 3, 4):
                raise ValueError("Unsupported WAV parameters for spectrogram export.")
            if frames * channels * width > 64 * 1024 * 1024:
                raise ValueError("WAV is too large for a full spectrogram export; use a shorter sample.")
            raw = audio.readframes(frames)
        samples = AudioPlugin._decode_pcm_samples(raw, width).reshape(frames, channels)[:, 0].astype(np.float64)
        if samples.size < 256:
            raise ValueError("WAV is too short for a useful spectrogram.")
        frame_size, hop = 512, 128
        if samples.size < frame_size:
            frame_size = 2 ** int(np.floor(np.log2(samples.size)))
            hop = max(1, frame_size // 4)
        window = np.hanning(frame_size)
        columns = []
        for start in range(0, samples.size - frame_size + 1, hop):
            frame = samples[start:start + frame_size]
            magnitude = np.abs(np.fft.rfft(frame * window))
            columns.append(20 * np.log10(magnitude + 1e-9))
        if not columns:
            raise ValueError("Could not create spectrogram windows from this WAV.")
        matrix = np.stack(columns, axis=1)
        matrix -= float(matrix.max())
        matrix = np.clip((matrix + 80.0) * (255.0 / 80.0), 0, 255).astype(np.uint8)
        image = Image.fromarray(np.flipud(matrix), mode="L")
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with exclusive_binary_file(output_path) as stream:
            image.save(stream, format="PNG")
        return output_path

    def analyze(self, carrier_path: Path) -> dict[str, Any]:
        carrier_path = Path(carrier_path)
        if not carrier_path.exists():
            raise FileNotFoundError(f"File not found: {carrier_path}")
        if not carrier_path.is_file():
            raise ValueError("The supplied path is not a file.")
        if carrier_path.stat().st_size > AudioPayloadProcessor.MAX_WAV_SIZE_BYTES:
            raise ValueError("WAV file exceeds the 256 MB analysis safety limit.")
        try:
            with wave.open(str(carrier_path), "rb") as audio_file:
                channel_count = audio_file.getnchannels()
                sample_width_bytes = audio_file.getsampwidth()
                sample_rate_hz = audio_file.getframerate()
                frame_count = audio_file.getnframes()
                compression_type = audio_file.getcomptype()
                compression_name = audio_file.getcompname()
                if channel_count > self.MAX_ANALYSIS_CHANNELS:
                    raise ValueError(f"WAV analysis supports up to {self.MAX_ANALYSIS_CHANNELS} channels.")
                analyzed_frame_count = min(frame_count, self.MAX_ANALYSIS_FRAMES)
                raw_audio = audio_file.readframes(analyzed_frame_count)
        except (wave.Error, EOFError, OSError) as error:
            raise ValueError("The file is not a valid readable WAV audio file.") from error

        if compression_type != "NONE":
            raise ValueError("Only uncompressed PCM WAV files are supported currently.")
        if channel_count <= 0:
            raise ValueError("The WAV file has an invalid channel count.")
        if sample_width_bytes not in (1, 2, 3, 4):
            raise ValueError("The WAV file has an unsupported sample width.")
        if sample_rate_hz <= 0:
            raise ValueError("The WAV file has an invalid sample rate.")
        if frame_count <= 0:
            raise ValueError("The WAV file contains no audio frames.")

        sample_width_bits = sample_width_bytes * 8
        duration = frame_count / sample_rate_hz
        expected_bytes = analyzed_frame_count * channel_count * sample_width_bytes
        total_audio_bytes = frame_count * channel_count * sample_width_bytes
        if len(raw_audio) != expected_bytes:
            raise ValueError("The WAV audio sample data is incomplete.")
        samples = self._decode_pcm_samples(raw_audio, sample_width_bytes)
        if samples.size != analyzed_frame_count * channel_count:
            raise ValueError("The WAV sample count does not match the analysed frame count.")
        samples_by_frame = samples.reshape(analyzed_frame_count, channel_count)
        raw_bytes_by_frame = np.frombuffer(raw_audio, dtype=np.uint8).reshape(analyzed_frame_count, channel_count, sample_width_bytes)

        channel_results: dict[str, dict[str, Any]] = {}
        for index in range(channel_count):
            channel_results[f"channel_{index + 1}"] = self._analyze_channel(
                samples_by_frame[:, index],
                raw_bytes_by_frame[:, index, 0],
                sample_rate_hz,
                sample_width_bits,
            )

        warnings: list[str] = []
        if analyzed_frame_count < frame_count:
            warnings.append(
                f"Signal analysis sampled the first {analyzed_frame_count:,} of {frame_count:,} frames to bound memory use. File metadata and duration cover the complete recording."
            )
        if sample_rate_hz < 8000:
            warnings.append("Sample rate is below 8 kHz; high-frequency content cannot be represented.")
        if sample_rate_hz > 192000:
            warnings.append("Sample rate is unusually high; verify the WAV header and intended recording format.")
        if sample_width_bits not in (8, 16, 24, 32):
            warnings.append("Unexpected PCM sample width.")

        return {
            "file_name": carrier_path.name,
            "format": "wav",
            "file_size_bytes": carrier_path.stat().st_size,
            "audio": {
                "riff_container": self._riff_chunk_analysis(carrier_path),
                "channel_count": channel_count,
                "sample_width_bytes": sample_width_bytes,
                "sample_width_bits": sample_width_bits,
                "sample_rate_hz": sample_rate_hz,
                "frame_count": frame_count,
                "duration_seconds": round(duration, 7),
                "compression_type": compression_type,
                "compression_name": compression_name,
                "estimated_bit_rate_bps": sample_rate_hz * channel_count * sample_width_bits,
                "audio_data_bytes": total_audio_bytes,
                "analysis_audio_bytes": expected_bytes,
                "sample_rate_assessment": "common rate" if 8000 <= sample_rate_hz <= 192000 else "unusual rate; review warning",
            },
            "signal_analysis": {
                "sample_count_per_channel": analyzed_frame_count,
                "analysis_truncated": analyzed_frame_count < frame_count,
                "analysis_frame_limit": self.MAX_ANALYSIS_FRAMES,
                "interleaved_stream_scan": {
                    "msb_first": self._lsb_stream_scan(raw_bytes_by_frame[:, :, 0].reshape(-1), "big"),
                    "lsb_first": self._lsb_stream_scan(raw_bytes_by_frame[:, :, 0].reshape(-1), "little"),
                },
                "channels": channel_results,
                "channel_relationships": self._channel_relationships(samples_by_frame, sample_rate_hz),
                "warnings": warnings,
                "interpretation_note": "Frequency, phase relationship, autocorrelation and LSB statistics are descriptive indicators. They do not independently prove hidden data, editing or tampering.",
                "resource_note": "Signal measurements use a bounded sample to keep memory use predictable. Duration and file metadata describe the complete WAV.",
            },
        }

    def embed(self, carrier_path: Path, payload_path: Path, output_path: Path, password: str | None = None) -> Path:
        return embed_with_processor(AudioPayloadProcessor, carrier_path, payload_path, output_path, password)

    def extract(self, carrier_path: Path, output_dir: Path, password: str | None = None, require_encrypted: bool = False) -> Path:
        return extract_with_processor(AudioPayloadProcessor, carrier_path, output_dir, password, require_encrypted=require_encrypted)
