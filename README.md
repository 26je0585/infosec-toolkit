
# Multi-Format Steganography and Digital Forensics Toolkit

A Python-based toolkit for identifying, analysing and processing digital
media through a modular plugin architecture.

The project combines forensic analysis with an initial image
steganography implementation.

## Current Features

### Core Architecture
- Modular project structure
- Abstract plugin interface
- Dynamic plugin discovery
- Automatic file-format identification
- JSON analysis reports
- Command-line interface with analyze, embed and extract operations

### Image Analysis
- PNG and BMP identification
- Image dimensions and pixel count
- RGB and RGBA channel statistics
- Image metadata inspection using Pillow
- LSB parity distribution
- Eight-bit bit-plane analysis
- Theoretical RGB LSB capacity estimation

### Image Payload Processing
- Versioned payload package support
- PNG and BMP payload embedding
- PNG and BMP payload extraction
- Original filename preservation
- Payload length validation
- CRC32 integrity verification
- Insufficient-capacity rejection
- Existing-file overwrite protection
- Original carrier file preservation

The current image payload prototype uses sequential RGB
least-significant-bit placement. It is not encrypted and is not
designed to resist detection.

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

- `infosec_toolkit/core`: Core modules and processing components
- `infosec_toolkit/plugins`: Format-specific plugins
- `tests`: Automated tests
- `samples`: Sample input files
- `outputs`: Generated files and recovered payloads

## Setup

Create and activate a virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

## Command-Line Usage

The application supports three main operations.

### 1. Analyze

Analyse a supported file:

```bash
python -m infosec_toolkit.cli analyze samples/sample.png
```

Save the forensic report as JSON:

```bash
python -m infosec_toolkit.cli analyze samples/sample.png --report outputs/image_report.json
```

Supported analysis formats:

- PNG
- BMP
- WAV
- TXT
- PDF
- DOCX

The original analysis syntax is also supported:

```bash
python -m infosec_toolkit.cli samples/sample.png
```

### 2. Embed

Embed a payload file into a PNG or BMP carrier:

```bash
python -m infosec_toolkit.cli embed samples/carrier.png samples/secret.txt --output outputs/embedded.png
```

The command:
1. Identifies the carrier image.
2. Creates a versioned payload package.
3. Checks image capacity.
4. Embeds the package into the image.
5. Saves a new output image.

### 3. Extract

Extract a payload from a PNG or BMP carrier:

```bash
python -m infosec_toolkit.cli extract outputs/embedded.png --output outputs/recovered/
```

The command:
1. Identifies the carrier image.
2. Reads the stored payload package.
3. Validates the package.
4. Checks the CRC32 checksum.
5. Recovers the original file.
6. Saves it in the requested output directory.

Readable UTF-8 text files with `.txt` or `.md` extensions receive
a small terminal preview after extraction.

The output directory is created automatically when needed.

## Run Tests

Run the automated test suite:

```bash
pytest -q
```

## Important Limitations

- Payload embedding and extraction currently support PNG and BMP only.
- Audio and document plugins currently provide forensic analysis.
- Password-based authenticated encryption has not yet been implemented.
- CRC32 detects accidental corruption; it is not cryptographic authentication.
- The current image embedding method is a basic prototype and is not
  designed to resist steganalysis.
- Forensic indicators require human interpretation and do not prove
  that a file is malicious.
