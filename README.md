# Multi-Format Steganography and Digital Forensics Toolkit

A Python-based toolkit for identifying, analyzing and processing
digital media using a modular plugin architecture.

## Features

- Dynamic plugin discovery
- Automatic file-format identification
- PNG and BMP image plugin foundation
- Command-line interface
- Modular architecture

## Technologies

- Python 3.12.3
- argparse
- importlib
- Pillow
- NumPy
- SciPy
- pytest

## Project Structure

- infosec_toolkit/core: Core application components
- infosec_toolkit/plugins: Format-specific plugins
- tests: Automated tests
- samples: Sample input files
- outputs: Generated files
- reports: Analysis reports

## Running the Application

Activate the virtual environment:

```bash
source .venv/bin/activate