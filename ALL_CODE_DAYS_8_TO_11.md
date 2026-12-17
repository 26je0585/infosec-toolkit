# Infosec Toolkit — Days 8–11 complete code bundle

Copy these complete files into the root of your existing `infosec-toolkit` repository. The ZIP is an overlay and includes only files added or replaced in this batch.

## `requirements.txt`

```text
Pillow>=10.0.0
numpy>=1.26.0
pypdf>=5.0.0
python-docx>=1.1.2
pytest>=8.0.0
```

## `README.md`

```markdown
# Multi-Format Steganography and Digital Forensics Toolkit

A Python-based toolkit for identifying and analyzing digital media through a modular plugin architecture. The current implementation focuses on read-only inspection and forensic indicators.

## Current Features

- Automatic detection of PNG, BMP, PDF, WAV, DOCX, ZIP and UTF-8 / BOM-marked UTF-16 text files
- Dynamic plugin discovery by supported file format
- Image metadata inspection using Pillow
- Optional external metadata analysis using ExifTool
- Image dimensions, pixel count and RGB/RGBA channel statistics
- LSB parity distribution and eight-bit bit-plane analysis
- File header inspection and selected container-end checks
- WAV properties and uncompressed PCM validation
- Audio analysis for 8-bit, 16-bit, 24-bit and 32-bit PCM
- Per-channel amplitude, RMS, peak and zero-crossing measurements
- Dominant frequency and spectral centroid estimates
- Additional audio measurements: crest factor, clipping indicators, exact-zero runs, spectral flatness and broad frequency-band energy
- TXT analysis for zero-width characters, unusual whitespace, repeated spaces, nonstandard controls and mixed-script words
- PDF inspection for encryption status, pages, metadata, annotations, form fields, attachment names and XMP presence
- DOCX inspection for paragraphs, tables, hidden text runs, tracked changes, comments, embedded-object names, images, external relationships and core metadata
- JSON analysis reports and command-line interface

## Technologies

- Python 3.12
- Pillow
- NumPy
- pypdf
- python-docx
- Python `wave`, `zipfile` and XML libraries
- ExifTool (optional external utility)
- pytest

## Project Structure

- `infosec_toolkit/core`: Core application components and analyzers
- `infosec_toolkit/plugins`: Format-specific plugins
- `tests`: Automated tests
- `samples`: Sample input files
- `outputs`: Generated files
- `reports`: Analysis reports

## Setup

Activate the virtual environment:

```bash
source .venv/bin/activate
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

ExifTool is optional. If installed, the toolkit uses it for additional metadata analysis.

## Run Analysis

```bash
python -m infosec_toolkit.cli samples/sample.png
python -m infosec_toolkit.cli samples/sample.wav
python -m infosec_toolkit.cli samples/sample.txt
python -m infosec_toolkit.cli samples/sample.pdf
python -m infosec_toolkit.cli samples/sample.docx
```

Save a JSON report:

```bash
python -m infosec_toolkit.cli samples/sample.pdf --report reports/sample_pdf_analysis.json
```

## Run Tests

```bash
python -m pytest -v
```

## Important Limitations

- These checks produce indicators, not conclusions. A high or unusual measurement is not proof of concealed data, tampering or malicious content.
- PDF text extraction is not OCR; image-only pages may have no extractable text.
- Encrypted PDFs are identified, but content analysis is skipped without a password.
- PDF attachment names are listed, but attachment contents are not extracted.
- DOCX analysis does not execute embedded objects or follow external links.
- The DOCX plugin supports `.docx`, not legacy `.doc` files.
- TXT detection uses a bounded sample to identify plausible text encoding; the document plugin then validates the complete file.
- WAV analysis currently supports uncompressed PCM files only.
- PDF and ZIP header-end/appended-data analysis is not implemented yet.
- Image, audio and document embedding and extraction are not part of this analysis batch.
```

## `infosec_toolkit/core/audio_forensics.py`

```python
from __future__ import annotations

from typing import Any

import numpy as np


class AudioForensicsAnalyzer:
    """Calculate additional descriptive measurements for decoded WAV samples.

    These measurements are indicators for a human reviewer. They do not prove
    that a recording contains hidden information or has been modified.
    """

    @staticmethod
    def analyze_channel(
        channel_samples: np.ndarray,
        sample_rate_hz: int,
        sample_width_bits: int,
    ) -> dict[str, Any]:
        """Return amplitude, clipping, silence-run and frequency-band details."""

        samples = np.asarray(channel_samples, dtype=np.int64)
        if samples.size == 0:
            raise ValueError("Audio channel contains no samples.")
        if sample_rate_hz <= 0:
            raise ValueError("Sample rate must be greater than zero.")
        if sample_width_bits not in (8, 16, 24, 32):
            raise ValueError("Unsupported PCM sample width.")

        values = samples.astype(np.float64)
        absolute_values = np.abs(values)
        maximum_possible = float(1 << (sample_width_bits - 1))
        peak = float(np.max(absolute_values))
        mean_absolute = float(np.mean(absolute_values))
        rms = float(np.sqrt(np.mean(values ** 2)))
        crest_factor = peak / rms if rms > 0 else 0.0

        # A sample at or very near the digital limit may be a clipping
        # indicator. A high value alone does not prove recording distortion.
        clipping_threshold = maximum_possible * 0.999
        clipped_count = int(np.count_nonzero(absolute_values >= clipping_threshold))
        clipped_percentage = (clipped_count / samples.size) * 100.0

        zero_mask = samples == 0
        padded_zero_mask = np.concatenate(([False], zero_mask, [False]))
        transitions = np.flatnonzero(
            padded_zero_mask[1:] != padded_zero_mask[:-1]
        )
        zero_run_lengths = transitions[1::2] - transitions[::2]
        longest_zero_run = (
            int(np.max(zero_run_lengths)) if zero_run_lengths.size else 0
        )

        spectral_flatness = 0.0
        band_energy_percent = {
            "below_250_hz": 0.0,
            "250_to_2000_hz": 0.0,
            "2000_hz_and_above": 0.0,
        }

        if samples.size >= 2 and np.any(values):
            centered = values - float(np.mean(values))
            window = np.hanning(samples.size)
            spectrum = np.abs(np.fft.rfft(centered * window)) ** 2
            frequencies = np.fft.rfftfreq(samples.size, d=1.0 / sample_rate_hz)

            # Exclude DC (zero frequency) from the spectral measurements.
            power = spectrum[1:]
            positive_frequencies = frequencies[1:]
            if power.size and float(np.sum(power)) > 0:
                epsilon = np.finfo(np.float64).tiny
                geometric_mean = float(np.exp(np.mean(np.log(np.maximum(power, epsilon)))))
                arithmetic_mean = float(np.mean(power))
                spectral_flatness = geometric_mean / arithmetic_mean if arithmetic_mean else 0.0

                total_energy = float(np.sum(power))
                band_masks = {
                    "below_250_hz": positive_frequencies < 250.0,
                    "250_to_2000_hz": (positive_frequencies >= 250.0)
                    & (positive_frequencies < 2000.0),
                    "2000_hz_and_above": positive_frequencies >= 2000.0,
                }
                for band_name, mask in band_masks.items():
                    band_energy_percent[band_name] = (
                        float(np.sum(power[mask])) / total_energy
                    ) * 100.0

        return {
            "mean_absolute_amplitude": round(mean_absolute, 3),
            "crest_factor": round(crest_factor, 6),
            "clipping_sample_count": clipped_count,
            "clipping_sample_percentage": round(clipped_percentage, 4),
            "longest_exact_zero_run_samples": longest_zero_run,
            "longest_exact_zero_run_seconds": round(
                longest_zero_run / sample_rate_hz, 6
            ),
            "spectral_flatness": round(spectral_flatness, 8),
            "frequency_band_energy_percent": {
                name: round(value, 4)
                for name, value in band_energy_percent.items()
            },
            "interpretation_note": (
                "These are descriptive signal measurements, not proof of "
                "concealed content, editing, or tampering."
            ),
        }
```

## `infosec_toolkit/plugins/audio/plugin.py`

```python
import wave
from pathlib import Path
from typing import Any

import numpy as np

from ...core.audio_forensics import AudioForensicsAnalyzer
from ...core.plugin_interface import BasePlugin


class AudioPlugin(BasePlugin):
    """Plugin responsible for defensive WAV audio analysis."""

    @property
    def name(self) -> str:
        return "Audio Plugin"

    @property
    def supported_formats(self) -> tuple[str, ...]:
        return ("wav",)

    @staticmethod
    def _decode_pcm_samples(raw_audio: bytes, sample_width_bytes: int) -> np.ndarray:
        """Convert little-endian PCM bytes into signed numerical samples."""
        if sample_width_bytes == 1:
            # Standard 8-bit PCM WAV samples are unsigned.
            return np.frombuffer(raw_audio, dtype=np.uint8).astype(np.int16) - 128

        if sample_width_bytes == 2:
            return np.frombuffer(raw_audio, dtype="<i2").astype(np.int64)

        if sample_width_bytes == 3:
            byte_values = np.frombuffer(raw_audio, dtype=np.uint8)
            if byte_values.size % 3 != 0:
                raise ValueError("Incomplete 24-bit PCM sample data.")
            triplets = byte_values.reshape(-1, 3).astype(np.int64)
            samples = (
                triplets[:, 0]
                | (triplets[:, 1] << 8)
                | (triplets[:, 2] << 16)
            )
            negative_mask = (samples & 0x800000) != 0
            samples[negative_mask] -= 1 << 24
            return samples

        if sample_width_bytes == 4:
            return np.frombuffer(raw_audio, dtype="<i4").astype(np.int64)

        raise ValueError("Unsupported PCM sample width.")

    @staticmethod
    def _analyze_channel(
        channel_samples: np.ndarray,
        sample_rate_hz: int,
        sample_width_bits: int,
    ) -> dict[str, Any]:
        """Calculate basic amplitude and frequency measurements per channel."""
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

        exact_zero_count = int(np.count_nonzero(samples == 0))
        exact_zero_percentage = (exact_zero_count / sample_count) * 100.0
        full_scale_count = int(
            np.count_nonzero(
                (samples == -maximum_possible_amplitude)
                | (samples == maximum_possible_amplitude - 1)
            )
        )

        if sample_count > 1:
            zero_crossings = int(
                np.count_nonzero(
                    np.signbit(samples[1:]) != np.signbit(samples[:-1])
                )
            )
            zero_crossing_rate = zero_crossings / (sample_count - 1)
        else:
            zero_crossing_rate = 0.0

        centered_samples = samples_float - mean_amplitude
        dominant_frequency_hz = None
        spectral_centroid_hz = None
        frequency_resolution_hz = sample_rate_hz / sample_count

        if sample_count >= 2 and np.max(np.abs(centered_samples)) > 0:
            window = np.hanning(sample_count)
            spectrum = np.abs(np.fft.rfft(centered_samples * window))
            frequencies = np.fft.rfftfreq(sample_count, d=1.0 / sample_rate_hz)
            positive_frequencies = frequencies[1:]
            positive_magnitudes = spectrum[1:]
            total_magnitude = float(np.sum(positive_magnitudes))

            if positive_magnitudes.size and total_magnitude > 0:
                strongest_index = int(np.argmax(positive_magnitudes))
                dominant_frequency_hz = float(positive_frequencies[strongest_index])
                spectral_centroid_hz = float(
                    np.sum(positive_frequencies * positive_magnitudes)
                    / total_magnitude
                )

        return {
            "sample_count": sample_count,
            "minimum_sample_value": minimum_value,
            "maximum_sample_value": maximum_value,
            "mean_amplitude": round(mean_amplitude, 3),
            "rms_amplitude": round(rms_amplitude, 3),
            "peak_amplitude": peak_amplitude,
            "normalized_peak_amplitude": round(normalized_peak, 6),
            "exact_zero_sample_count": exact_zero_count,
            "exact_zero_sample_percentage": round(exact_zero_percentage, 3),
            "samples_at_full_scale": full_scale_count,
            "zero_crossing_rate": round(zero_crossing_rate, 6),
            "dominant_frequency_hz": (
                round(dominant_frequency_hz, 2)
                if dominant_frequency_hz is not None else None
            ),
            "spectral_centroid_hz": (
                round(spectral_centroid_hz, 2)
                if spectral_centroid_hz is not None else None
            ),
            "frequency_resolution_hz": round(frequency_resolution_hz, 3),
        }

    def analyze(self, carrier_path: Path) -> dict[str, Any]:
        """Inspect WAV properties and analyze decoded PCM samples."""
        if not carrier_path.exists():
            raise FileNotFoundError(f"File not found: {carrier_path}")
        if not carrier_path.is_file():
            raise ValueError("The supplied path is not a file.")

        try:
            with wave.open(str(carrier_path), "rb") as audio_file:
                channel_count = audio_file.getnchannels()
                sample_width_bytes = audio_file.getsampwidth()
                sample_rate_hz = audio_file.getframerate()
                frame_count = audio_file.getnframes()
                compression_type = audio_file.getcomptype()
                compression_name = audio_file.getcompname()
                raw_audio = audio_file.readframes(frame_count)
        except (wave.Error, EOFError, OSError) as error:
            raise ValueError(
                "The file is not a valid readable WAV audio file."
            ) from error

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
        duration_seconds = frame_count / sample_rate_hz
        estimated_bit_rate_bps = sample_rate_hz * channel_count * sample_width_bits
        audio_data_bytes = frame_count * channel_count * sample_width_bytes
        if len(raw_audio) != audio_data_bytes:
            raise ValueError("The WAV audio sample data is incomplete.")

        samples = self._decode_pcm_samples(raw_audio, sample_width_bytes)
        if samples.size != frame_count * channel_count:
            raise ValueError("The WAV sample count does not match its header.")
        samples_by_frame = samples.reshape(frame_count, channel_count)

        channel_results: dict[str, dict[str, Any]] = {}
        for channel_index in range(channel_count):
            channel_name = f"channel_{channel_index + 1}"
            channel_samples = samples_by_frame[:, channel_index]
            basic_results = self._analyze_channel(
                channel_samples, sample_rate_hz, sample_width_bits
            )
            forensic_results = AudioForensicsAnalyzer.analyze_channel(
                channel_samples, sample_rate_hz, sample_width_bits
            )
            channel_results[channel_name] = {
                **basic_results,
                **forensic_results,
            }

        return {
            "file_name": carrier_path.name,
            "format": "wav",
            "file_size_bytes": carrier_path.stat().st_size,
            "audio": {
                "channel_count": channel_count,
                "sample_width_bytes": sample_width_bytes,
                "sample_width_bits": sample_width_bits,
                "sample_rate_hz": sample_rate_hz,
                "frame_count": frame_count,
                "duration_seconds": round(duration_seconds, 6),
                "compression_type": compression_type,
                "compression_name": compression_name,
                "estimated_bit_rate_bps": estimated_bit_rate_bps,
                "audio_data_bytes": audio_data_bytes,
            },
            "signal_analysis": {
                "sample_count_per_channel": frame_count,
                "channels": channel_results,
                "interpretation_note": (
                    "Signal measurements describe decoded PCM samples. "
                    "They do not independently prove hidden information or tampering."
                ),
            },
        }

    def embed(
        self,
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
        password: str | None = None,
    ) -> Path:
        raise NotImplementedError(
            "Audio embedding is outside the current analysis-only phase."
        )

    def extract(
        self,
        carrier_path: Path,
        output_dir: Path,
        password: str | None = None,
    ) -> Path:
        raise NotImplementedError(
            "Audio extraction is outside the current analysis-only phase."
        )
```

## `infosec_toolkit/plugins/document/__init__.py`

```python

```

## `infosec_toolkit/plugins/document/text_analysis.py`

```python
from __future__ import annotations

import re
import unicodedata
from typing import Any


ZERO_WIDTH_CHARACTERS = {
    "\u200b",  # ZERO WIDTH SPACE
    "\u200c",  # ZERO WIDTH NON-JOINER
    "\u200d",  # ZERO WIDTH JOINER
    "\u2060",  # WORD JOINER
    "\ufeff",  # ZERO WIDTH NO-BREAK SPACE / BOM
}

UNUSUAL_WHITESPACE = {
    "\u00a0",  # NO-BREAK SPACE
    "\u1680",  # OGHAM SPACE MARK
    "\u2000", "\u2001", "\u2002", "\u2003", "\u2004",
    "\u2005", "\u2006", "\u2007", "\u2008", "\u2009",
    "\u200a", "\u202f", "\u205f", "\u3000",
}


def _script_name(character: str) -> str | None:
    """Return a broad script label for Latin, Greek or Cyrillic letters."""
    if not character.isalpha():
        return None
    unicode_name = unicodedata.name(character, "")
    for script in ("LATIN", "CYRILLIC", "GREEK"):
        if script in unicode_name:
            return script.title()
    return "Other"


def _mixed_script_token_count(text: str) -> int:
    """Count words that contain letters from multiple detected scripts."""
    tokens = re.findall(r"[^\W_]+", text, flags=re.UNICODE)
    mixed_count = 0
    for token in tokens:
        scripts = {
            script
            for character in token
            if (script := _script_name(character)) is not None
        }
        if len(scripts) > 1:
            mixed_count += 1
    return mixed_count


def analyze_text_content(text: str) -> dict[str, Any]:
    """Count text structure and potentially unusual Unicode characters."""
    lines = text.splitlines()
    if text and not lines:
        lines = [text]

    words = re.findall(r"\b\w+\b", text, flags=re.UNICODE)
    zero_width_counts = {
        f"U+{ord(character):04X}": text.count(character)
        for character in sorted(ZERO_WIDTH_CHARACTERS)
        if character in text
    }
    unusual_whitespace_counts = {
        f"U+{ord(character):04X}": text.count(character)
        for character in sorted(UNUSUAL_WHITESPACE)
        if character in text
    }

    repeated_spaces = sum(
        len(match.group(0)) - 1
        for match in re.finditer(r" {2,}", text)
    )
    trailing_whitespace_lines = sum(
        1 for line in lines if line.rstrip(" \t") != line
    )

    nonstandard_controls = []
    for character in text:
        category = unicodedata.category(character)
        if category == "Cc" and character not in "\t\n\r\f":
            code_point = f"U+{ord(character):04X}"
            nonstandard_controls.append(code_point)

    control_counts: dict[str, int] = {}
    for code_point in nonstandard_controls:
        control_counts[code_point] = control_counts.get(code_point, 0) + 1

    return {
        "character_count": len(text),
        "word_count": len(words),
        "line_count": len(lines),
        "zero_width_character_count": sum(zero_width_counts.values()),
        "zero_width_characters": zero_width_counts,
        "unusual_whitespace_count": sum(unusual_whitespace_counts.values()),
        "unusual_whitespace_characters": unusual_whitespace_counts,
        "repeated_ascii_space_extra_count": repeated_spaces,
        "trailing_whitespace_line_count": trailing_whitespace_lines,
        "tab_character_count": text.count("\t"),
        "nonstandard_control_character_count": len(nonstandard_controls),
        "nonstandard_control_characters": control_counts,
        "mixed_script_token_count": _mixed_script_token_count(text),
        "interpretation_note": (
            "These are text-structure indicators. They may be normal formatting "
            "or language features and require human review."
        ),
    }
```

## `infosec_toolkit/plugins/document/plugin.py`

```python
from __future__ import annotations

import zipfile
from pathlib import Path
from typing import Any
import xml.etree.ElementTree as ET

from docx import Document as WordDocument
from pypdf import PdfReader

from ...core.file_detector import FileDetector
from ...core.plugin_interface import BasePlugin
from .text_analysis import analyze_text_content


MAX_DOCUMENT_SIZE = 50 * 1024 * 1024
MAX_DOCX_EXPANDED_SIZE = 100 * 1024 * 1024
MAX_DOCX_ENTRIES = 10_000
MAX_PDF_PAGES = 2_000
MAX_PDF_TEXT_CHARACTERS = 1_500_000
WORD_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
PACKAGE_REL_NS = "{http://schemas.openxmlformats.org/package/2006/relationships}"


class DocumentPlugin(BasePlugin):
    """Read-only first-pass analysis for TXT, PDF and DOCX documents."""

    @property
    def name(self) -> str:
        return "Document Plugin"

    @property
    def supported_formats(self) -> tuple[str, ...]:
        return ("txt", "pdf", "docx")

    def analyze(self, carrier_path: Path) -> dict[str, Any]:
        if not carrier_path.exists():
            raise FileNotFoundError(f"File not found: {carrier_path}")
        if not carrier_path.is_file():
            raise ValueError("The supplied path is not a file.")
        file_size = carrier_path.stat().st_size
        if file_size > MAX_DOCUMENT_SIZE:
            raise ValueError(
                f"Document is larger than the {MAX_DOCUMENT_SIZE // (1024 * 1024)} MB limit."
            )

        # Match the project's core design: classify by file contents rather
        # than trusting a filename extension supplied by the user.
        detected_format = FileDetector().detect(carrier_path)
        if detected_format == "txt":
            return self._analyze_txt(carrier_path)
        if detected_format == "pdf":
            return self._analyze_pdf(carrier_path)
        if detected_format == "docx":
            return self._analyze_docx(carrier_path)
        raise ValueError("Document Plugin supports TXT, PDF and DOCX files.")

    @staticmethod
    def _read_text_file(file_path: Path) -> tuple[str, str]:
        raw_data = file_path.read_bytes()
        if raw_data.startswith((b"\xff\xfe", b"\xfe\xff")):
            try:
                return raw_data.decode("utf-16"), "utf-16"
            except UnicodeDecodeError as error:
                raise ValueError("The text file has invalid UTF-16 encoding.") from error
        try:
            return raw_data.decode("utf-8-sig"), "utf-8"
        except UnicodeDecodeError as error:
            raise ValueError(
                "The text file is not valid UTF-8 or BOM-marked UTF-16."
            ) from error

    def _analyze_txt(self, file_path: Path) -> dict[str, Any]:
        text, encoding = self._read_text_file(file_path)
        return {
            "file_name": file_path.name,
            "format": "txt",
            "file_size_bytes": file_path.stat().st_size,
            "document": {
                "encoding": encoding,
                "text_analysis": analyze_text_content(text),
            },
        }

    @staticmethod
    def _safe_pdf_metadata(reader: PdfReader) -> dict[str, str]:
        metadata_result: dict[str, str] = {}
        metadata = reader.metadata
        if metadata is None:
            return metadata_result
        for key, value in metadata.items():
            if value is not None:
                metadata_result[str(key)] = str(value)[:2_000]
        return metadata_result

    def _analyze_pdf(self, file_path: Path) -> dict[str, Any]:
        try:
            reader = PdfReader(str(file_path), strict=False)
        except Exception as error:
            raise ValueError(f"Could not read PDF document: {error}") from error

        encrypted = bool(reader.is_encrypted)
        result: dict[str, Any] = {
            "file_name": file_path.name,
            "format": "pdf",
            "file_size_bytes": file_path.stat().st_size,
            "document": {
                "encrypted": encrypted,
                "page_count": None,
                "metadata": {},
                "pages_with_text": 0,
                "extracted_text_character_count": 0,
                "annotation_count": 0,
                "text_annotation_count": 0,
                "form_field_count": 0,
                "attachment_names": [],
                "xmp_metadata_present": False,
                "open_action_present": False,
                "analysis_limited": False,
            },
            "notes": [
                "PDF text extraction is not OCR; image-only pages may contain no extractable text.",
                "Attachment names are listed, but attachment contents are not extracted.",
            ],
        }

        if encrypted:
            result["notes"].append(
                "The PDF is encrypted. Content analysis was skipped because no password was supplied."
            )
            result["document"]["analysis_limited"] = True
            return result

        result["document"]["metadata"] = self._safe_pdf_metadata(reader)
        page_count = len(reader.pages)
        result["document"]["page_count"] = page_count
        if page_count > MAX_PDF_PAGES:
            raise ValueError(
                f"PDF has more than the supported limit of {MAX_PDF_PAGES} pages."
            )

        total_text_characters = 0
        pages_with_text = 0
        annotation_count = 0
        text_annotation_count = 0

        for page in reader.pages:
            if total_text_characters >= MAX_PDF_TEXT_CHARACTERS:
                result["document"]["analysis_limited"] = True
                break
            try:
                page_text = page.extract_text() or ""
            except Exception:
                page_text = ""
                result["notes"].append(
                    "At least one page produced an extraction error and was skipped."
                )
            remaining = MAX_PDF_TEXT_CHARACTERS - total_text_characters
            page_text = page_text[:remaining]
            total_text_characters += len(page_text)
            if page_text.strip():
                pages_with_text += 1

            try:
                annotations = page.get("/Annots", []) or []
                for annotation_reference in annotations:
                    annotation = annotation_reference.get_object()
                    annotation_count += 1
                    if str(annotation.get("/Subtype", "")) == "/Text":
                        text_annotation_count += 1
            except Exception:
                result["notes"].append(
                    "At least one page annotation list could not be fully inspected."
                )

        try:
            attachments = reader.attachments
            attachment_names = sorted(str(name) for name in attachments.keys())
        except Exception:
            attachment_names = []
            result["notes"].append("PDF attachment names could not be read.")

        try:
            fields = reader.get_fields() or {}
            form_field_count = len(fields)
        except Exception:
            form_field_count = 0
            result["notes"].append("PDF form fields could not be inspected.")

        try:
            xmp_metadata_present = reader.xmp_metadata is not None
        except Exception:
            xmp_metadata_present = False

        try:
            root = reader.trailer.get("/Root")
            root_object = root.get_object() if root is not None else {}
            open_action_present = "/OpenAction" in root_object
        except Exception:
            open_action_present = False

        result["document"].update(
            {
                "pages_with_text": pages_with_text,
                "extracted_text_character_count": total_text_characters,
                "annotation_count": annotation_count,
                "text_annotation_count": text_annotation_count,
                "form_field_count": form_field_count,
                "attachment_names": attachment_names,
                "xmp_metadata_present": xmp_metadata_present,
                "open_action_present": open_action_present,
            }
        )
        if result["document"]["analysis_limited"]:
            result["notes"].append(
                f"Text inspection stopped at {MAX_PDF_TEXT_CHARACTERS} characters."
            )
        return result

    @staticmethod
    def _validate_docx_package(file_path: Path) -> tuple[zipfile.ZipFile, list[zipfile.ZipInfo]]:
        try:
            archive = zipfile.ZipFile(file_path, "r")
        except (zipfile.BadZipFile, OSError) as error:
            raise ValueError("The DOCX file is not a readable ZIP package.") from error

        entries = archive.infolist()
        if len(entries) > MAX_DOCX_ENTRIES:
            archive.close()
            raise ValueError("DOCX package contains too many ZIP entries.")

        expanded_total = sum(item.file_size for item in entries)
        if expanded_total > MAX_DOCX_EXPANDED_SIZE:
            archive.close()
            raise ValueError("DOCX expanded content exceeds the safety limit.")

        for item in entries:
            if item.file_size > 1_000_000 and item.compress_size > 0:
                ratio = item.file_size / item.compress_size
                if ratio > 250:
                    archive.close()
                    raise ValueError("DOCX contains an unusually compressed entry.")

        names = set(archive.namelist())
        required = {"[Content_Types].xml", "word/document.xml"}
        if not required.issubset(names):
            archive.close()
            raise ValueError("The ZIP file does not have the required DOCX structure.")

        try:
            content_types_root = ET.fromstring(archive.read("[Content_Types].xml"))
            main_document_type_found = any(
                element.attrib.get("PartName") == "/word/document.xml"
                and element.attrib.get("ContentType", "").endswith(
                    "wordprocessingml.document.main+xml"
                )
                for element in content_types_root
            )
        except (ET.ParseError, KeyError) as error:
            archive.close()
            raise ValueError("DOCX content-type metadata is invalid.") from error

        if not main_document_type_found:
            archive.close()
            raise ValueError("The file is not a valid DOCX document package.")
        return archive, entries

    @staticmethod
    def _xml_text_length(element: ET.Element) -> int:
        return sum(len(node.text or "") for node in element.iter(WORD_NS + "t"))

    @staticmethod
    def _is_xml_true(element: ET.Element | None) -> bool:
        if element is None:
            return False
        value = element.attrib.get(WORD_NS + "val", "1").lower()
        return value not in {"0", "false", "off", "no"}

    def _analyze_docx(self, file_path: Path) -> dict[str, Any]:
        archive, entries = self._validate_docx_package(file_path)
        try:
            document_xml = ET.fromstring(archive.read("word/document.xml"))
            all_paragraphs = document_xml.findall(".//" + WORD_NS + "p")
            document_body = document_xml.find(WORD_NS + "body")
            top_level_paragraphs = (
                document_body.findall(WORD_NS + "p")
                if document_body is not None else all_paragraphs
            )
            paragraph_texts: list[str] = []
            for paragraph in all_paragraphs:
                paragraph_texts.append(
                    "".join(node.text or "" for node in paragraph.iter(WORD_NS + "t"))
                )
            combined_text = "\n".join(paragraph_texts)

            hidden_run_count = 0
            hidden_character_count = 0
            for run in document_xml.findall(".//" + WORD_NS + "r"):
                properties = run.find(WORD_NS + "rPr")
                if properties is None:
                    continue
                hidden = self._is_xml_true(properties.find(WORD_NS + "vanish"))
                hidden_special = self._is_xml_true(
                    properties.find(WORD_NS + "specVanish")
                )
                if hidden or hidden_special:
                    hidden_run_count += 1
                    hidden_character_count += self._xml_text_length(run)

            inserted_text_count = 0
            deleted_text_count = 0
            for insertion in document_xml.findall(".//" + WORD_NS + "ins"):
                inserted_text_count += self._xml_text_length(insertion)
            for deletion in document_xml.findall(".//" + WORD_NS + "del"):
                deleted_text_count += self._xml_text_length(deletion)

            table_count = len(document_xml.findall(".//" + WORD_NS + "tbl"))
            comments_count = 0
            if "word/comments.xml" in archive.namelist():
                comments_root = ET.fromstring(archive.read("word/comments.xml"))
                comments_count = len(comments_root.findall(WORD_NS + "comment"))

            entry_names = [item.filename for item in entries]
            embedded_objects = sorted(
                name for name in entry_names if name.startswith("word/embeddings/")
            )
            image_count = sum(
                1 for name in entry_names if name.startswith("word/media/")
            )
            external_relationship_count = 0
            for name in entry_names:
                if name.endswith(".rels"):
                    try:
                        relationships_root = ET.fromstring(archive.read(name))
                    except ET.ParseError:
                        continue
                    external_relationship_count += sum(
                        1
                        for relation in relationships_root.findall(
                            PACKAGE_REL_NS + "Relationship"
                        )
                        if relation.attrib.get("TargetMode", "").lower() == "external"
                    )
        except (ET.ParseError, KeyError, RuntimeError) as error:
            raise ValueError(f"Could not inspect DOCX XML structures: {error}") from error
        finally:
            archive.close()

        try:
            word_document = WordDocument(str(file_path))
            properties = word_document.core_properties
            metadata = {
                "title": properties.title or "",
                "subject": properties.subject or "",
                "author": properties.author or "",
                "keywords": properties.keywords or "",
                "created": properties.created.isoformat() if properties.created else None,
                "modified": properties.modified.isoformat() if properties.modified else None,
                "last_modified_by": properties.last_modified_by or "",
            }
            python_docx_table_count = len(word_document.tables)
        except Exception as error:
            raise ValueError(f"Could not read DOCX document properties: {error}") from error

        return {
            "file_name": file_path.name,
            "format": "docx",
            "file_size_bytes": file_path.stat().st_size,
            "document": {
                "paragraph_count": len(top_level_paragraphs),
                "table_count": max(table_count, python_docx_table_count),
                "text_analysis": analyze_text_content(combined_text),
                "hidden_run_count": hidden_run_count,
                "hidden_text_character_count": hidden_character_count,
                "tracked_inserted_text_character_count": inserted_text_count,
                "tracked_deleted_text_character_count": deleted_text_count,
                "comment_count": comments_count,
                "embedded_object_names": embedded_objects,
                "image_count": image_count,
                "external_relationship_count": external_relationship_count,
                "metadata": metadata,
            },
            "notes": [
                "DOCX inspection reads document structure and metadata; it does not execute embedded objects.",
                "An indicator such as hidden formatting or an external relationship is not proof of malicious content.",
            ],
        }

    def embed(
        self,
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
        password: str | None = None,
    ) -> Path:
        raise NotImplementedError(
            "Document embedding is outside the current analysis-only phase."
        )

    def extract(
        self,
        carrier_path: Path,
        output_dir: Path,
        password: str | None = None,
    ) -> Path:
        raise NotImplementedError(
            "Document extraction is outside the current analysis-only phase."
        )
```

## `infosec_toolkit/core/file_detector.py`

```python
from __future__ import annotations

import codecs
import zipfile
from pathlib import Path


class FileDetector:
    """Identify supported file formats from their content, not their names."""

    SIGNATURES = {
        "png": (b"\x89PNG\r\n\x1a\n", 0),
        "bmp": (b"BM", 0),
        "pdf": (b"%PDF-", 0),
        "zip": (b"PK\x03\x04", 0),
    }

    DOCX_MAIN_CONTENT_TYPE = "wordprocessingml.document.main+xml"

    @staticmethod
    def is_docx_package(file_path: Path) -> bool:
        """Check the required package entries and DOCX main content type."""
        if not zipfile.is_zipfile(file_path):
            return False
        try:
            with zipfile.ZipFile(file_path, "r") as archive:
                names = set(archive.namelist())
                if not {"[Content_Types].xml", "word/document.xml"}.issubset(names):
                    return False
                content_types = archive.read("[Content_Types].xml")
                return FileDetector.DOCX_MAIN_CONTENT_TYPE.encode("ascii") in content_types
        except (OSError, zipfile.BadZipFile, KeyError):
            return False

    @staticmethod
    def looks_like_text(file_path: Path) -> bool:
        """Return True for a UTF-8 or BOM-marked UTF-16 text sample."""
        try:
            with file_path.open("rb") as file:
                sample = file.read(8192)
        except OSError:
            return False
        if not sample:
            return True

        if sample.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
            decoder = codecs.getincrementaldecoder("utf-16")("strict")
        elif sample.startswith(codecs.BOM_UTF8):
            decoder = codecs.getincrementaldecoder("utf-8-sig")("strict")
        else:
            decoder = codecs.getincrementaldecoder("utf-8")("strict")

        try:
            decoded = decoder.decode(sample, final=False)
        except UnicodeDecodeError:
            return False

        for character in decoded:
            if character == "\x00":
                return False
            if ord(character) < 32 and character not in "\t\n\r\f":
                return False
        return True

    def detect(self, file_path: Path) -> str:
        """Return png, bmp, pdf, wav, docx, zip or txt based on file bytes."""
        if not file_path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")
        if not file_path.is_file():
            raise ValueError("The supplied path is not a file.")

        with file_path.open("rb") as file:
            header = file.read(16)

        if header[:4] == b"RIFF" and header[8:12] == b"WAVE":
            return "wav"

        for file_format, (signature, offset) in self.SIGNATURES.items():
            if header[offset:offset + len(signature)] == signature:
                if file_format == "zip" and self.is_docx_package(file_path):
                    return "docx"
                return file_format

        if self.looks_like_text(file_path):
            return "txt"

        raise ValueError("Unsupported or unrecognized file format.")
```

## `infosec_toolkit/core/header_analyzer.py`

```python
from pathlib import Path
from typing import Any

from .file_detector import FileDetector


class HeaderAnalyzer:
    """Inspect file signatures and selected container-end indicators."""

    @staticmethod
    def _signature_matches(header: bytes, file_format: str, file_path: Path) -> bool:
        if file_format == "wav":
            return header[:4] == b"RIFF" and header[8:12] == b"WAVE"
        if file_format == "docx":
            return FileDetector.is_docx_package(file_path)
        if file_format == "txt":
            return FileDetector.looks_like_text(file_path)
        signature, offset = FileDetector.SIGNATURES[file_format]
        return header[offset:offset + len(signature)] == signature

    @staticmethod
    def _not_checked(note: str) -> dict[str, Any]:
        return {
            "checked": False,
            "detected": None,
            "appended_bytes": None,
            "note": note,
        }

    def _check_png_end(self, file_path: Path) -> dict[str, Any]:
        file_size = file_path.stat().st_size
        png_signature = b"\x89PNG\r\n\x1a\n"
        with file_path.open("rb") as file:
            if file.read(8) != png_signature:
                return self._not_checked("The PNG signature is invalid.")
            while file.tell() < file_size:
                chunk_header = file.read(8)
                if len(chunk_header) != 8:
                    return self._not_checked("A complete PNG chunk header was not found.")
                chunk_length = int.from_bytes(chunk_header[:4], "big")
                chunk_type = chunk_header[4:8]
                remaining_bytes = file_size - file.tell()
                if chunk_length + 4 > remaining_bytes:
                    return self._not_checked("A PNG chunk extends beyond the file.")
                file.seek(chunk_length + 4, 1)
                if chunk_type == b"IEND":
                    trailing_bytes = file_size - file.tell()
                    return {
                        "checked": True,
                        "detected": trailing_bytes > 0,
                        "appended_bytes": trailing_bytes,
                        "method": "PNG IEND chunk",
                        "note": (
                            "Bytes were found after the PNG end chunk."
                            if trailing_bytes > 0
                            else "No bytes were found after the PNG end chunk."
                        ),
                    }
        return {
            "checked": True,
            "detected": None,
            "appended_bytes": None,
            "method": "PNG IEND chunk",
            "note": "The PNG end chunk was not found.",
        }

    def _check_declared_size(
        self, file_path: Path, file_format: str
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        file_size = file_path.stat().st_size
        if file_format == "bmp":
            size_field_offset = 2
            size_adjustment = 0
            method = "BMP declared file-size field"
        elif file_format == "wav":
            size_field_offset = 4
            size_adjustment = 8
            method = "WAV RIFF size field"
        else:
            raise ValueError("Unsupported format for size checking.")

        with file_path.open("rb") as file:
            file.seek(size_field_offset)
            size_bytes = file.read(4)
        if len(size_bytes) != 4:
            return (
                {"checked": False, "note": "The file-size field is incomplete."},
                self._not_checked("The container size could not be read."),
            )

        stored_size = int.from_bytes(size_bytes, "little")
        if stored_size == 0:
            return (
                {"checked": False, "note": "The declared size is zero."},
                self._not_checked("The container size is unavailable."),
            )

        declared_size = stored_size + size_adjustment
        if declared_size == file_size:
            status = "matches"
            appended_bytes = 0
        elif declared_size < file_size:
            status = "extra_bytes_after_declared_container"
            appended_bytes = file_size - declared_size
        else:
            status = "declared_size_exceeds_actual_file"
            appended_bytes = 0

        size_result = {
            "checked": True,
            "declared_size_bytes": declared_size,
            "actual_file_size_bytes": file_size,
            "status": status,
        }
        appended_result = {
            "checked": True,
            "detected": declared_size < file_size,
            "appended_bytes": appended_bytes,
            "method": method,
            "note": (
                "The actual file is larger than its declared container size."
                if declared_size < file_size
                else (
                    "The declared container size matches the file size."
                    if declared_size == file_size
                    else "The declared container size exceeds the actual file size."
                )
            ),
        }
        return size_result, appended_result

    def analyze(self, file_path: Path, file_format: str) -> dict[str, Any]:
        if not file_path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")
        if not file_path.is_file():
            raise ValueError("The supplied path is not a file.")

        file_format = file_format.lower().lstrip(".")
        supported_formats = set(FileDetector.SIGNATURES) | {
            "wav", "txt", "docx"
        }
        if file_format not in supported_formats:
            raise ValueError("Unsupported file format for header analysis.")

        with file_path.open("rb") as file:
            header = file.read(16)
        signature_matches = self._signature_matches(header, file_format, file_path)
        if not signature_matches:
            raise ValueError(
                "The file header does not match the supplied file format."
            )

        file_size = file_path.stat().st_size
        if file_format == "png":
            container_size_check = {
                "checked": False,
                "note": "PNG uses an end chunk rather than a declared file-size field.",
            }
            appended_data = self._check_png_end(file_path)
        elif file_format in {"bmp", "wav"}:
            container_size_check, appended_data = self._check_declared_size(
                file_path, file_format
            )
        else:
            container_size_check = {
                "checked": False,
                "note": "A container-size check is not implemented for this format yet.",
            }
            appended_data = self._not_checked(
                "An end-of-container check is not implemented for this format yet."
            )

        ascii_preview = "".join(
            chr(byte) if 32 <= byte <= 126 else "." for byte in header
        )
        return {
            "file_name": file_path.name,
            "format": file_format,
            "file_size_bytes": file_size,
            "header": {
                "first_16_bytes_hex": header.hex(" "),
                "ascii_preview": ascii_preview,
                "signature_matches": signature_matches,
            },
            "container_size_check": container_size_check,
            "appended_data": appended_data,
        }
```

## `tests/test_audio_forensics.py`

```python
import numpy as np

from infosec_toolkit.core.audio_forensics import AudioForensicsAnalyzer


def test_tone_has_signal_measurements():
    sample_rate = 8000
    times = np.arange(sample_rate) / sample_rate
    samples = (12_000 * np.sin(2 * np.pi * 440 * times)).astype(np.int16)
    result = AudioForensicsAnalyzer.analyze_channel(samples, sample_rate, 16)

    assert result["mean_absolute_amplitude"] > 0
    assert result["crest_factor"] > 1
    assert result["spectral_flatness"] >= 0
    assert sum(result["frequency_band_energy_percent"].values()) > 99


def test_silence_has_a_full_length_zero_run():
    samples = np.zeros(1200, dtype=np.int16)
    result = AudioForensicsAnalyzer.analyze_channel(samples, 8000, 16)

    assert result["longest_exact_zero_run_samples"] == 1200
    assert result["longest_exact_zero_run_seconds"] == 0.15
    assert result["clipping_sample_count"] == 0
    assert result["spectral_flatness"] == 0


def test_near_full_scale_samples_are_counted_as_clipping_indicators():
    samples = np.array([0, 32767, -32768, 100, -100], dtype=np.int16)
    result = AudioForensicsAnalyzer.analyze_channel(samples, 8000, 16)

    assert result["clipping_sample_count"] == 2
    assert result["clipping_sample_percentage"] == 40.0


def test_zero_run_between_nonzero_samples_is_measured():
    samples = np.array([10, 0, 0, 0, -10, 0], dtype=np.int16)
    result = AudioForensicsAnalyzer.analyze_channel(samples, 8000, 16)

    assert result["longest_exact_zero_run_samples"] == 3
    assert result["longest_exact_zero_run_seconds"] == 0.000375
```

## `tests/test_file_detector.py`

```python
import zipfile

import pytest

from infosec_toolkit.core.file_detector import FileDetector


def create_docx_package(file_path):
    content_types = b'''<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml" />
</Types>'''
    with zipfile.ZipFile(file_path, "w") as archive:
        archive.writestr("[Content_Types].xml", content_types)
        archive.writestr("word/document.xml", "<document />")


def test_detect_png(tmp_path):
    path = tmp_path / "test.bin"
    path.write_bytes(b"\x89PNG\r\n\x1a\n")
    assert FileDetector().detect(path) == "png"


def test_detect_bmp(tmp_path):
    path = tmp_path / "test.bin"
    path.write_bytes(b"BM")
    assert FileDetector().detect(path) == "bmp"


def test_detect_wav(tmp_path):
    path = tmp_path / "test.bin"
    path.write_bytes(b"RIFF" + (4).to_bytes(4, "little") + b"WAVE")
    assert FileDetector().detect(path) == "wav"


def test_reject_non_wav_riff_file(tmp_path):
    path = tmp_path / "test.avi"
    path.write_bytes(b"RIFF" + (4).to_bytes(4, "little") + b"AVI ")
    with pytest.raises(ValueError):
        FileDetector().detect(path)


def test_detect_pdf(tmp_path):
    path = tmp_path / "document.bin"
    path.write_bytes(b"%PDF-1.7\n")
    assert FileDetector().detect(path) == "pdf"


def test_detect_utf8_text_even_with_wrong_extension(tmp_path):
    path = tmp_path / "notes.data"
    path.write_text("A plain UTF-8 text file.\nSecond line.", encoding="utf-8")
    assert FileDetector().detect(path) == "txt"


def test_detect_utf16_text(tmp_path):
    path = tmp_path / "unicode.data"
    path.write_text("Hello from UTF-16", encoding="utf-16")
    assert FileDetector().detect(path) == "txt"


def test_detect_docx_package(tmp_path):
    path = tmp_path / "wordfile.zip"
    create_docx_package(path)
    assert FileDetector().detect(path) == "docx"


def test_detect_regular_zip(tmp_path):
    path = tmp_path / "archive.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("sample.txt", "hello")
    assert FileDetector().detect(path) == "zip"


def test_reject_unsupported_binary(tmp_path):
    path = tmp_path / "binary.bin"
    path.write_bytes(b"\x00\x01\x02\x03\xff\xfe")
    with pytest.raises(ValueError):
        FileDetector().detect(path)


def test_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        FileDetector().detect(tmp_path / "missing.bin")
```

## `tests/test_header_analyzer.py`

```python
import zipfile

import pytest

from infosec_toolkit.core.header_analyzer import HeaderAnalyzer


PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
PNG_IEND = b"\x00\x00\x00\x00IEND\xaeB`\x82"


def create_docx_package(file_path):
    content_types = b'''<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml" />
</Types>'''
    with zipfile.ZipFile(file_path, "w") as archive:
        archive.writestr("[Content_Types].xml", content_types)
        archive.writestr("word/document.xml", "<document />")


def test_png_detects_appended_bytes(tmp_path):
    path = tmp_path / "test.png"
    path.write_bytes(PNG_SIGNATURE + PNG_IEND + b"EXTRA")
    report = HeaderAnalyzer().analyze(path, "png")
    assert report["header"]["signature_matches"] is True
    assert report["appended_data"]["detected"] is True
    assert report["appended_data"]["appended_bytes"] == 5


def test_png_without_appended_bytes(tmp_path):
    path = tmp_path / "test.png"
    path.write_bytes(PNG_SIGNATURE + PNG_IEND)
    report = HeaderAnalyzer().analyze(path, "png")
    assert report["appended_data"]["detected"] is False
    assert report["appended_data"]["appended_bytes"] == 0


def test_bmp_detects_appended_bytes(tmp_path):
    path = tmp_path / "test.bmp"
    bmp_header = b"BM" + (14).to_bytes(4, "little") + b"\x00" * 8
    path.write_bytes(bmp_header + b"EXTRA")
    report = HeaderAnalyzer().analyze(path, "bmp")
    assert report["container_size_check"]["status"] == "extra_bytes_after_declared_container"
    assert report["appended_data"]["appended_bytes"] == 5


def test_wav_detects_appended_bytes(tmp_path):
    path = tmp_path / "test.wav"
    path.write_bytes(b"RIFF" + (4).to_bytes(4, "little") + b"WAVE" + b"EXTRA")
    report = HeaderAnalyzer().analyze(path, "wav")
    assert report["appended_data"]["detected"] is True
    assert report["appended_data"]["appended_bytes"] == 5


def test_text_file_header_is_accepted(tmp_path):
    path = tmp_path / "readme.txt"
    path.write_text("Text content", encoding="utf-8")
    report = HeaderAnalyzer().analyze(path, "txt")
    assert report["header"]["signature_matches"] is True
    assert report["appended_data"]["checked"] is False


def test_docx_package_header_is_accepted(tmp_path):
    path = tmp_path / "sample.docx"
    create_docx_package(path)
    report = HeaderAnalyzer().analyze(path, "docx")
    assert report["header"]["signature_matches"] is True
    assert report["appended_data"]["checked"] is False


def test_wrong_format_is_rejected(tmp_path):
    path = tmp_path / "file.txt"
    path.write_text("plain text", encoding="utf-8")
    with pytest.raises(ValueError, match="does not match"):
        HeaderAnalyzer().analyze(path, "pdf")
```

## `tests/test_document_plugin.py`

```python
import zipfile

from docx import Document
from docx.shared import Pt
from pypdf import PdfReader, PdfWriter

from infosec_toolkit.core.plugin_manager import PluginManager
from infosec_toolkit.plugins.document.plugin import DocumentPlugin


def make_pdf(path, title="Sample PDF"):
    writer = PdfWriter()
    writer.add_blank_page(width=300, height=300)
    writer.add_metadata({"/Title": title, "/Author": "Test Author"})
    with path.open("wb") as output:
        writer.write(output)


def test_analyze_text_file(tmp_path):
    path = tmp_path / "sample.txt"
    path.write_text("Hello world\nThis is a test.", encoding="utf-8")
    result = DocumentPlugin().analyze(path)

    assert result["format"] == "txt"
    assert result["document"]["encoding"] == "utf-8"
    assert result["document"]["text_analysis"]["word_count"] == 6
    assert result["document"]["text_analysis"]["line_count"] == 2


def test_text_analysis_finds_zero_width_mixed_script_and_whitespace(tmp_path):
    path = tmp_path / "indicators.txt"
    path.write_text("Hello\u200b  world  \nраypal", encoding="utf-8")
    result = DocumentPlugin().analyze(path)["document"]["text_analysis"]

    assert result["zero_width_character_count"] == 1
    assert result["repeated_ascii_space_extra_count"] == 2
    assert result["trailing_whitespace_line_count"] == 1
    assert result["mixed_script_token_count"] >= 1


def test_analyze_pdf_metadata_and_pages(tmp_path):
    path = tmp_path / "sample.pdf"
    make_pdf(path)
    result = DocumentPlugin().analyze(path)

    assert result["format"] == "pdf"
    assert result["document"]["page_count"] == 1
    assert result["document"]["metadata"]["/Title"] == "Sample PDF"
    assert result["document"]["encrypted"] is False


def test_encrypted_pdf_is_reported_without_content_analysis(tmp_path):
    path = tmp_path / "locked.pdf"
    writer = PdfWriter()
    writer.add_blank_page(width=300, height=300)
    writer.encrypt("test-password")
    with path.open("wb") as output:
        writer.write(output)

    result = DocumentPlugin().analyze(path)
    assert result["document"]["encrypted"] is True
    assert result["document"]["analysis_limited"] is True


def test_docx_metadata_and_structure(tmp_path):
    path = tmp_path / "sample.docx"
    document = Document()
    document.core_properties.title = "DOCX Sample"
    document.add_paragraph("First paragraph")
    document.add_paragraph("Second paragraph")
    document.add_table(rows=1, cols=2)
    document.save(path)

    result = DocumentPlugin().analyze(path)
    assert result["format"] == "docx"
    assert result["document"]["paragraph_count"] == 2
    assert result["document"]["table_count"] == 1
    assert result["document"]["metadata"]["title"] == "DOCX Sample"


def test_docx_detects_hidden_text_run(tmp_path):
    path = tmp_path / "hidden.docx"
    document = Document()
    paragraph = document.add_paragraph()
    run = paragraph.add_run("review this")
    run.font.hidden = True
    document.save(path)

    result = DocumentPlugin().analyze(path)
    assert result["document"]["hidden_run_count"] == 1
    assert result["document"]["hidden_text_character_count"] == len("review this")


def test_plugin_manager_discovers_document_formats():
    manager = PluginManager()
    manager.discover_plugins()

    assert manager.get_plugin("txt").name == "Document Plugin"
    assert manager.get_plugin("pdf").name == "Document Plugin"
    assert manager.get_plugin("docx").name == "Document Plugin"


def test_text_detection_does_not_depend_on_filename_extension(tmp_path):
    path = tmp_path / "notes.payload"
    path.write_text("Text content with an unusual extension.", encoding="utf-8")
    result = DocumentPlugin().analyze(path)
    assert result["format"] == "txt"
```
