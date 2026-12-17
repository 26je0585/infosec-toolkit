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
