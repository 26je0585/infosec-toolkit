# Multi-Format Steganography and Digital Forensics Toolkit

A Python-based toolkit for identifying and analyzing digital media
through a modular plugin architecture.

The current implementation focuses on read-only inspection,
forensic indicators and payload-integrity foundations.

## Current Features

### Core Architecture

- Modular project structure
- Abstract plugin interface
- Dynamic plugin discovery
- Automatic file format identification
- JSON analysis reports
- Command-line interface

### Image Analysis

- PNG and BMP identification
- Image dimensions and pixel count
- RGB and RGBA channel statistics
- Image metadata inspection using Pillow
- LSB parity distribution
- Eight-bit bit-plane analysis

### Metadata and Header Analysis

- File signature validation
- PNG end-chunk analysis
- BMP and WAV declared-size checks
- Optional ExifTool metadata inspection
- GPS and MakerNotes excluded from external metadata reports

### Audio Analysis

- WAV file identification
- Channel count and sample rate
- Sample width and duration
- PCM validation
- 8-bit, 16-bit, 24-bit and 32-bit sample decoding
- Per-channel amplitude and RMS measurements
- Peak and zero-crossing measurements
- Dominant frequency and spectral centroid
- Crest factor and clipping indicators
- Exact-zero runs
- Spectral flatness
- Broad frequency-band energy

### Document Analysis

- TXT, PDF and DOCX identification
- Text word, line and character counts
- Zero-width character inspection
- Unusual whitespace inspection
- Mixed-script word indicators
- PDF metadata and page inspection
- PDF annotation and form-field counts
- PDF attachment name listing
- DOCX metadata and paragraph inspection
- Hidden text run indicators
- Tracked insertion and deletion counts
- DOCX comments, tables, images and embedded-object names
- External relationship counts

### Payload Package Foundation

- Versioned binary payload package
- Original filename field
- Payload length field
- CRC32 checksum
- Payload package validation
- Capacity calculation
- Filename validation
- Truncated and corrupted package rejection

## Technologies

- Python 3.12
- Pillow
- NumPy
- pypdf
- python-docx
- Python wave and zipfile modules
- XML processing
- ExifTool (optional)
- pytest

## Project Structure

- `infosec_toolkit/core`: Core modules and analyzers
- `infosec_toolkit/plugins`: Format-specific analysis plugins
- `tests`: Automated tests
- `samples`: Sample input files
- `outputs`: Generated files
- `reports`: Analysis reports

## Setup

Activate the virtual environment:

```bash
source .venv/bin/activate