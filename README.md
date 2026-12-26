# Multi-Format Steganography and Digital Forensics Toolkit

A Python command-line toolkit for identifying and analysing multiple media/document formats and embedding or extracting payloads in six carrier formats. A dynamic plugin manager discovers analysis/operation modules at runtime; shared low-level payload processors and format-aware helpers remain in `core/`.

The project has two main use cases:

1. **Digital forensic analysis** — identify a file from its content, inspect metadata and structure, calculate format-specific statistics, and produce detailed reports.
2. **Steganography** — embed a payload in a carrier and recover the original file, optionally using password-based authenticated encryption.

> Analysis results are forensic indicators, not automatic proof of hidden data, tampering or malicious activity. Review findings in context.

---

## Features

### Automatic identification and plugin architecture

- Detect supported formats from file contents rather than relying only on filename extensions.
- Discover plugin modules at runtime.
- Use a common plugin contract for `supported_formats`, `detect_format`, `analyze`, `embed` and `extract`.
- Route payload operations through discovered plugins, without a format-specific dispatcher in the core.
- Add a new binary format by adding a plugin package and its tests; the plugin supplies its own content detector and operations. Text-like formats need a detection-priority choice so a specific parser wins over the generic TXT fallback.
- Payload embedding/extraction also checks that the carrier filename extension matches the detected format (`.jpg` and `.jpeg` are accepted aliases). Analysis is content-based and does not require a matching extension.

### Forensic analysis

| Format | Analysis provided |
|---|---|
| PNG | Dimensions, mode, metadata, RGB/RGBA statistics, 256-bin histograms, entropy, bit planes, LSB statistics, colour counts, channel correlation, chunk listing, CRC checks and trailing-data checks. |
| BMP | Dimensions, mode, metadata, channel statistics, histograms, bit planes, LSB statistics, colour analysis, DIB/file-header fields, pixel offset, row stride and declared-size checks. |
| WAV | RIFF chunk listing, LIST/INFO and Broadcast-WAV metadata, PCM properties, sample rate, channels, duration, amplitude statistics, RMS/peak, clipping indicators, zero crossings, FFT dominant frequency, spectral centroid/rolloff, frequency-band energy, spectral flatness, LSB distribution and bounded LSB stream scanning, windowed noise-floor/phase indicators, autocorrelation echo/repetition candidates and channel relationships. |
| TXT | Encoding, character/word/line counts, zero-width characters, unusual whitespace, bidi controls, control characters, mixed-script tokens and an expanded set of common confusable lookalikes. |
| PDF | Encryption state, metadata, page summaries, extractable text statistics, invisible/tiny text rendering indicators, annotations and comments, form fields, embedded attachment names/sizes/digests/header signatures, JavaScript indicators, XMP presence, open-action and revision indicators. |
| DOCX | Metadata, paragraphs/tables, hidden runs in body/headers/footers, white/tiny text formatting, tracked insertions/deletions, comments, font and style counts, hyperlinks, bookmarks, embedded objects, images, custom XML, unreferenced ZIP members and external relationships. |
| JPEG | Analysis only: marker/segment structure and trailing bytes. Payload embedding/extraction is intentionally refused. |
| ZIP | Analysis only: member names, sizes, CRCs, compression methods, duplicate names, suspicious paths, symlinks, timestamps, high compression ratios, CRC testing and appended bytes. Members are not extracted or executed. |

Common analysis also includes:

- Raw header bytes and an ASCII preview.
- A bounded embedded-signature scan for common file/container signatures, including DOCX content.
- Optional export of 24 RGB bit-plane images and WAV spectrograms.
- Bounded LSB-stream searches for printable strings and common signatures in image/audio carriers.
- PNG IEND, BMP/WAV declared size, PDF EOF and DOCX ZIP end-record checks for appended bytes.
- Optional ExifTool metadata inspection when ExifTool is installed and available on `PATH`.
- JSON export containing the complete structured findings.
- Human-readable terminal and text reports with grouped sections and plain-language labels.

### Embedding and extraction

| Carrier | Method | Notes |
|---|---|---|
| PNG | RGB channel LSB | One bit per eligible RGB channel; alpha is not used. |
| BMP | RGB channel LSB | One bit per eligible RGB channel. |
| WAV | Integer PCM sample LSB | Supports 8-, 16-, 24- and 32-bit integer PCM. |
| TXT | Zero-width Unicode encoding | UTF-8 and BOM-marked UTF-16; detectable by Unicode inspection. |
| PDF | Embedded-file attachment | Attachment-based; not pixel/sample LSB. |
| DOCX | Additional ZIP package entry | The visible document body is retained; document editors may remove unknown package entries when re-saving. |

The shared payload workflow handles optional encryption and restores the original filename when extracting. It writes a new carrier and does not intentionally overwrite the original carrier or payload.

### Password protection

When enabled, the payload package is protected using:

- **Argon2id** for password-based derivation of a 256-bit encryption key.
- **AES-256-GCM** for encryption and authenticated integrity checking.
- A fresh random 16-byte salt and 12-byte nonce per encryption.
- Version and Argon2id parameter fields in the encrypted envelope.
- Version-2 HKDF key separation: distinct AES-GCM and image-position subkeys are derived from the Argon2id master key.
- HMAC-SHA256 Feistel permutation for reproducible pseudorandom encrypted-body placement in PNG/BMP carriers; legacy version-1 encrypted carriers remain readable.

The password is requested through hidden terminal input and is not stored in the carrier. A wrong password or modified encrypted payload is rejected. The recovered file is written as a normal file; it does not require the toolkit password again unless the original payload itself was independently password-protected.

Legacy unencrypted version-1 payload packages remain extractable. CRC32 remains a legacy accidental-corruption check; it is not encryption or cryptographic authentication.

---

## Project structure

```text
infosec-toolkit/
│
├── README.md
├── pyproject.toml
├── requirements.txt
├── .gitignore
│
├── infosec_toolkit/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py
│   ├── payload_cli.py          # compatibility entry point
│   ├── core/
│   │   ├── file_detector.py
│   │   ├── plugin_interface.py
│   │   ├── plugin_manager.py
│   │   ├── payload_processor.py
│   │   ├── payload_workflow.py
│   │   ├── payload_codec.py
│   │   ├── payload_crypto.py
│   │   ├── image_payload.py
│   │   ├── audio_payload.py
│   │   ├── document_payload.py
│   │   ├── text_payload.py
│   │   ├── image_capacity.py
│   │   ├── audio_forensics.py
│   │   ├── header_analyzer.py
│   │   ├── signature_scanner.py
│   │   ├── safe_io.py
│   │   ├── exiftool_analyzer.py
│   │   └── reporting.py
│   └── plugins/
│       ├── image/
│       ├── audio/
│       ├── document/
│       └── archive/             # read-only ZIP analysis
│
├── tests/
├── samples/
│   ├── carriers/
│   └── payloads/
│
└── docs/
    ├── architecture.md
    ├── algorithms.md
    └── demonstration.md
```

See [docs/architecture.md](docs/architecture.md) for the plugin extension process, [docs/algorithms.md](docs/algorithms.md) for implementation details, [docs/demonstration.md](docs/demonstration.md) for sample workflows and [docs/validation.md](docs/validation.md) for the validation record.

---

## Installation

Requirements: Python 3.10 or newer and Git. Linux, WSL and Windows are supported; commands below are provided for both shells.

**Windows PowerShell**

```powershell
git clone https://github.com/26je0585/infosec-toolkit.git
cd infosec-toolkit
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

If PowerShell blocks activation, use the environment's Python directly for commands:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m infosec_toolkit --help
```

**Linux / WSL**

```bash
git clone https://github.com/26je0585/infosec-toolkit.git
cd infosec-toolkit
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

For an editable install with the `infosec-toolkit` command:

```bash
python -m pip install -e .
```

ExifTool is optional. If installed and available on `PATH`, the analysis CLI includes its metadata output. If it is not installed, the report records that it was unavailable.

---

## CLI usage

### Interactive menu

```bash
python -m infosec_toolkit
```

Or, after the editable install:

```bash
infosec-toolkit
```

The menu offers file analysis, payload embedding, payload extraction and a supported-format list.

### Analyse a file

```bash
python -m infosec_toolkit analyze samples/carriers/sample.png
```

Save both the complete JSON report and a readable text report:

```bash
python -m infosec_toolkit analyze samples/carriers/sample.png \
  --report reports/image-analysis.json \
  --text-report reports/image-analysis.txt
```

Skip optional ExifTool execution:

```bash
python -m infosec_toolkit analyze samples/carriers/sample.wav --no-exiftool
```

The original shorthand remains supported:

```bash
python -m infosec_toolkit samples/carriers/sample.pdf
```

### Embed without a password

```bash
python -m infosec_toolkit embed \
  samples/carriers/sample.png \
  samples/payloads/secret_message.txt \
  --output outputs/plain.png
```

### Embed with password protection

```bash
python -m infosec_toolkit embed \
  samples/carriers/sample.png \
  samples/payloads/secret_message.txt \
  --output outputs/protected.png \
  --encrypt
```

The CLI asks for a password and confirmation without echoing the characters typed.

### Extract a payload

```bash
python -m infosec_toolkit extract outputs/protected.png \
  --output-dir outputs/recovered
```

The CLI identifies an encrypted package and asks for the password. The recovered file is written under its original filename.

### Supported formats

```bash
python -m infosec_toolkit --help
python -m infosec_toolkit embed --help
python -m infosec_toolkit extract --help
```

`python -m infosec_toolkit.payload_cli` remains as a backward-compatible payload-only entry point; new use should prefer the unified CLI.

---

## Testing

Run the full suite:

```bash
python -m compileall -q infosec_toolkit tests
python -m pytest -q
```

The test suite covers file identification, dynamic plugin discovery and priority, forensic analysis, payload codecs, all six carrier workflows, password protection, wrong-password rejection, ciphertext modification, image capacity, legacy encryption compatibility, ZIP/JPEG analysis, output-file safety and report handling.

---

## Important limitations and interpretation

- The supported payload carriers are PNG, BMP, WAV, TXT, PDF and DOCX. JPEG and generic ZIP are analysis-only plugins; they do not embed or extract payloads. The interactive format list shows only payload-capable formats. Video processing is not implemented.
- WAV payload operations support uncompressed integer PCM only. IEEE float and extensible WAV are not supported.
- TXT payload operations use visible-to-forensic-tools zero-width markers; this is not an undetectable method. The text payload processor has a 2 MiB payload limit.
- PDF payloads are stored as attachments and DOCX payloads as extra ZIP entries. These methods are discoverable by container inspection.
- PDF text extraction is not OCR. Image-only pages may contain no extractable text. Encrypted PDFs are identified, but their contents are not analysed without a PDF password. Embedded attachment inspection is size-bounded and reports names, sizes, digests and leading signatures; it does not execute or extract attachments.
- Image exact-colour counting is skipped above a configured pixel threshold to control memory use. RGB correlation is sampled for large images.
- Some spectral and correlation measurements are descriptive indicators. Periodic music, speech and normal recording conditions can produce unusual LSB, autocorrelation or spectral values.
- Appended-data checks are format-aware indicators. They do not replace a full parser, malware scanner or specialist forensic suite.
- Encryption protects payload contents; it does not guarantee that an observer cannot detect the presence of embedded data.
- Losing the encryption password means the encrypted payload cannot be recovered.

Video steganography and archive/container forensics remain stretch goals, not part of the current core scope.

---

## Repository

https://github.com/26je0585/infosec-toolkit
