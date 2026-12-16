
# Multi-Format Steganography and Digital Forensics Toolkit

A Python-based toolkit for identifying, analyzing and processing digital media through a modular plugin architecture.

## Current Features

- Automatic PNG, BMP, PDF, WAV and ZIP format identification
- Dynamic plugin discovery
- Image metadata inspection using Pillow
- Optional external metadata analysis using ExifTool
- GPS and MakerNotes exclusion from external metadata reports
- Image dimensions and pixel count
- RGB/RGBA channel statistics
- LSB parity distribution analysis
- Eight-bit bit-plane analysis
- WAV audio properties and PCM validation
- Audio channel count, sample rate and sample width analysis
- Audio frame count and duration calculation
- Audio minimum, maximum, mean and RMS amplitude analysis
- Audio peak and exact-zero sample statistics
- Zero-crossing rate analysis
- Dominant frequency and spectral centroid analysis
- Separate signal analysis for stereo channels
- 8-bit, 16-bit, 24-bit and 32-bit PCM sample decoding
- File header inspection and signature validation
- PNG end-chunk analysis
- BMP and WAV declared-size checks for appended bytes
- JSON analysis reports
- Command-line interface

## Technologies

- Python 3.12
- Pillow
- NumPy
- Python wave module
- ExifTool (optional external utility)
- argparse
- importlib
- subprocess
- pytest

## Project Structure

- `infosec_toolkit/core`: Core application components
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

Analyze an image:

```bash
python -m infosec_toolkit.cli samples/sample.png
```

Analyze a WAV audio file:

```bash
python -m infosec_toolkit.cli samples/sample.wav
```

Save an audio report as JSON:

```bash
python -m infosec_toolkit.cli samples/sample.wav --report reports/day7_audio_analysis.json
```

## Run Tests

```bash
python -m pytest -v
```

## Project Status

Core architecture, dynamic plugin discovery, PNG/BMP image analysis, bit-plane analysis, initial file-header analysis, optional ExifTool metadata integration, basic WAV audio analysis and PCM signal analysis implemented.

## Notes

- LSB parity and bit-plane statistics are forensic observations. They do not independently prove that an image contains hidden data.
- Appended-data checks identify file-size or end-marker inconsistencies. Extra bytes do not necessarily indicate hidden information.
- GPS and MakerNotes metadata are excluded from the external metadata report.
- ExifTool is optional. The toolkit continues to operate if it is unavailable.
- Audio signal statistics describe decoded PCM samples. They do not independently prove hidden information or tampering.
- Frequency estimates depend on the sample rate and number of audio samples.
- WAV analysis currently supports uncompressed PCM audio.
- PDF and ZIP format identification is implemented, but their format-specific analysis is not yet implemented.
- Image and audio embedding and extraction will be implemented in a later phase.
