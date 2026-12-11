
# Multi-Format Steganography and Digital Forensics Toolkit

A Python-based toolkit for identifying, analyzing and processing digital media through a modular plugin architecture.

## Current Features

- Automatic PNG and BMP format identification
- Dynamic plugin discovery
- Image metadata inspection
- Image dimensions and pixel count
- RGB/RGBA channel statistics
- Basic LSB parity distribution analysis
- JSON analysis reports
- Command-line interface

## Technologies

- Python 3.12
- Pillow
- argparse
- importlib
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

## Run Image Analysis

```bash
python -m infosec_toolkit.cli samples/sample.png
```

Save the report as JSON:

```bash
python -m infosec_toolkit.cli samples/sample.png --report reports/sample_analysis.json
```

## Run Tests

```bash
python -m pytest -v
```

## Project Status

Core architecture and initial PNG/BMP image analysis implemented.

## Note

LSB parity statistics are basic forensic observations. They do not independently prove that an image contains hidden data.
