
# Multi-Format Steganography and Digital Forensics Toolkit

A Python-based toolkit for identifying, analysing, embedding and extracting
hidden data across multiple digital media formats.

The project combines digital forensics and steganography through a modular
architecture. It detects file formats, performs format-specific analysis,
and supports payload embedding and extraction with optional password-based
encryption.

---

## 1. Project Objectives

The toolkit is designed to provide two main use-cases.

### Use-case 1: Digital Forensic Analysis

Analyse a digital media file without requiring the user to know its format
in advance.

The toolkit performs:

- Automatic file-format identification.
- File-header and signature inspection.
- Metadata analysis.
- Detection of suspicious or appended data.
- Format-specific forensic analysis.
- Structured analysis report generation.

### Use-case 2: Steganography — Embedding and Extraction

Allow users to:

- Select a carrier file.
- Select a payload file.
- Optionally protect the payload using a password.
- Embed the payload using a format-appropriate method.
- Extract and recover the original payload.
- Verify payload integrity.

---

## 2. Key Features

### 2.1 Automatic File Detection

The toolkit identifies supported formats using file contents and signatures
rather than relying only on filename extensions.

Supported formats:

| Format | Description |
|---|---|
| PNG | Portable Network Graphics |
| BMP | Bitmap Image |
| WAV | Waveform Audio |
| TXT | Plain Text |
| PDF | Portable Document Format |
| DOCX | Word Document |

The toolkit also validates whether the detected format matches the
file extension before payload processing.

### 2.2 Plugin-Based Architecture

The project separates the core processing logic from format-specific
analysis and processing functionality.

The plugin architecture provides:

- Plugin discovery through the plugin manager.
- Format-specific analysis.
- A common processing workflow.
- Separate modules for payload embedding and extraction.
- Reusable core components.

The current payload processor dispatches the six supported formats
to their corresponding processors.

### 2.3 Digital Forensic Analysis

The toolkit provides format identification, metadata inspection,
header analysis and format-specific investigations.

#### Image Analysis

- Pixel statistics.
- RGB channel information.
- Bit-plane inspection.
- Least Significant Bit (LSB) analysis.
- Image-specific forensic inspection.

#### Audio Analysis

- Audio metadata inspection.
- Signal and sample analysis.
- Frequency and amplitude-related inspection.
- PCM sample analysis.
- Audio-specific forensic inspection.

#### Document Analysis

- PDF and DOCX structural inspection.
- Metadata inspection.
- Embedded object and attachment inspection.
- Hidden-text inspection.
- Zero-width and unusual Unicode character detection.
- Format-specific document analysis.

#### Metadata and Header Analysis

The toolkit includes metadata and header analysis components.

ExifTool can be used for additional metadata inspection when it is
installed and available on the system.

---

## 3. Payload Embedding and Extraction

The toolkit supports six carrier formats.

### 3.1 PNG and BMP

Method: Least Significant Bit (LSB) embedding.

- Payload bits are stored in RGB colour channels.
- The dimensions of the image remain unchanged.
- The payload package includes an identifier, version, original filename,
  payload length and CRC32 checksum.
- Carrier capacity is checked before embedding.
- Password-protected payloads use password-derived pseudorandom placement
  for encrypted payload data.

### 3.2 WAV

Method: PCM sample LSB embedding.

Supported sample widths:

- 8-bit PCM.
- 16-bit PCM.
- 24-bit PCM.
- 32-bit integer PCM.

The implementation modifies the least significant bit of selected
PCM sample bytes.

IEEE floating-point and extensible WAV formats are not supported.

### 3.3 TXT

Method: Zero-width Unicode encoding.

- Binary payload data is converted into invisible Unicode characters.
- The encoded data is placed between dedicated markers.
- The carrier's readable text is retained.
- UTF-8 and BOM-marked UTF-16 text are supported.

### 3.4 PDF

Method: Embedded-file attachment.

The toolkit stores its payload package as a PDF attachment.

This is an attachment-based method, not image-style LSB embedding.

### 3.5 DOCX

Method: ZIP package entry.

The toolkit adds an additional payload entry to the DOCX ZIP package
without changing the document's visible body text.

Applications may remove unrecognised package entries when saving a
modified document.

---

## 4. Password Protection

The toolkit supports optional password-based encryption.

### Cryptographic Components

| Component | Purpose |
|---|---|
| Argon2id | Password-based key derivation |
| AES-256-GCM | Authenticated payload encryption |
| Random salt | Makes each derived key unique |
| Random nonce | Provides a fresh encryption nonce |
| HMAC-SHA256 | Supports keyed pseudorandom image placement |
| CRC32 | Legacy package corruption detection |

### Embedding with a Password

Example:

```bash
python -m infosec_toolkit.payload_cli embed carrier.png secret.pdf --output protected.png --encrypt
```

The toolkit:

1. Requests a password.
2. Requests password confirmation.
3. Builds a payload package containing the original filename and contents.
4. Derives an encryption key using Argon2id.
5. Encrypts the package using AES-256-GCM.
6. Embeds the encrypted data into the selected carrier.

Passwords are entered through hidden terminal prompts.

### Extraction with a Password

Example:

```bash
python -m infosec_toolkit.payload_cli extract protected.png --output-dir outputs/recovered
```

The toolkit:

1. Identifies the carrier format.
2. Extracts the embedded package.
3. Detects whether the package is encrypted.
4. Requests the password.
5. Derives the encryption key.
6. Authenticates and decrypts the encrypted package.
7. Verifies the recovered package.
8. Restores the original file using its original filename.

The recovered file can then be opened normally.

### Security Properties

- Passwords are not stored in the carrier.
- Incorrect passwords are rejected.
- Modified encrypted data is rejected.
- Salt and nonce values are generated randomly.
- The original filename and payload contents are protected by encryption.
- Existing unencrypted packages remain supported.

Losing the password means the encrypted payload cannot be recovered.

Encryption protects payload contents but does not guarantee that the
existence of embedded data cannot be detected.

---

## 5. Project Architecture

The project separates the core functionality from format-specific processing.

### Core Components

| Component | Responsibility |
|---|---|
| FileDetector | Identifies file formats |
| PluginManager | Discovers and manages analysis plugins |
| HeaderAnalyzer | Inspects file headers |
| ExifToolAnalyzer | Inspects external metadata |
| PayloadCodec | Creates and validates payload packages |
| PayloadCrypto | Provides password-based encryption and decryption |
| PayloadProcessor | Coordinates payload embedding and extraction |
| ImagePayloadProcessor | Handles PNG and BMP payloads |
| AudioPayloadProcessor | Handles WAV payloads |
| TextPayloadProcessor | Handles TXT payloads |
| DocumentPayloadProcessor | Handles PDF and DOCX payloads |

### Processing Workflow

```text
                 USER INPUT
                     |
                     v
               FILE DETECTION
                     |
                     v
              FORMAT VALIDATION
                     |
                     v
              CORE PROCESSOR
                     |
          +----------+----------+
          |                     |
          v                     v
     ANALYSIS              EMBED / EXTRACT
          |                     |
          v                     v
    PLUGIN MANAGER        PAYLOAD PROCESSOR
          |                     |
          v                     v
   FORMAT ANALYSIS        FORMAT PROCESSOR
          |                     |
          v                     v
    REPORT OUTPUT        RECOVERED / EMBEDDED
```

### Password-Protected Workflow

```text
              ORIGINAL PAYLOAD
                     |
                     v
              PAYLOAD PACKAGE
                     |
                     v
                ARGON2ID
                     |
                     v
              DERIVED KEY
                     |
                     v
              AES-256-GCM
                     |
                     v
             ENCRYPTED PACKAGE
                     |
                     v
             CARRIER PROCESSOR
                     |
                     v
             PROTECTED CARRIER
```

---

## 6. Technology Stack

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Pillow | Image processing |
| NumPy | Numerical and image analysis |
| pypdf | PDF processing |
| python-docx | DOCX processing |
| wave / struct | WAV processing |
| cryptography | Argon2id and AES-GCM |
| ExifTool | External metadata analysis |
| pytest | Automated testing |
| Git and GitHub | Version control |

---

## 7. Installation

### Requirements

- Python 3.10 or newer.
- Git.
- VS Code.
- WSL or a Linux environment is recommended.

### Clone the Repository

```bash
git clone https://github.com/26je0585/infosec-toolkit.git
```

Move into the project directory:

```bash
cd infosec-toolkit
```

### Create a Virtual Environment

```bash
python3 -m venv .venv
```

Activate it:

```bash
source .venv/bin/activate
```

### Install Dependencies

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

---

## 8. Command-Line Usage

The toolkit provides separate command-line interfaces for forensic
analysis and payload operations.

### 8.1 Forensic Analysis CLI

Show available commands:

```bash
python -m infosec_toolkit.cli --help
```

Analyse a file:

```bash
python -m infosec_toolkit.cli analyze sample.png
```

Save a JSON report:

```bash
python -m infosec_toolkit.cli analyze sample.png --report reports/analysis.json
```

### 8.2 Payload CLI

Show available commands:

```bash
python -m infosec_toolkit.payload_cli --help
```

Embed a payload without password protection:

```bash
python -m infosec_toolkit.payload_cli embed carrier.png secret.txt --output output.png
```

Extract a payload:

```bash
python -m infosec_toolkit.payload_cli extract output.png --output-dir outputs/recovered
```

Embed with password protection:

```bash
python -m infosec_toolkit.payload_cli embed carrier.png secret.txt --output protected.png --encrypt
```

Extract a password-protected payload:

```bash
python -m infosec_toolkit.payload_cli extract protected.png --output-dir outputs/recovered
```

The toolkit requests the password when required.

---

## 9. Testing

The project uses pytest for automated testing.

Run all tests:

```bash
python -m pytest -q
```

Check Python syntax:

```bash
python -m compileall -q infosec_toolkit tests
```

Check code formatting and whitespace errors in Git:

```bash
git diff --check
```

### Test Coverage

The tests cover:

- File-format detection.
- Plugin functionality.
- Header and metadata analysis.
- Payload package encoding and decoding.
- Image payload embedding and extraction.
- Audio payload embedding and extraction.
- Text payload embedding and extraction.
- PDF and DOCX payload processing.
- Password-based encryption and decryption.
- Incorrect password handling.
- Encrypted data modification detection.
- Payload integrity checks.
- Carrier capacity validation.

---

## 10. Demonstration

A complete demonstration follows this workflow:

1. Create or select a carrier file.
2. Select an original payload file.
3. Embed the payload into the carrier.
4. Enable password protection when required.
5. Extract the payload using the same carrier.
6. Enter the password when requested.
7. Recover the payload under its original filename.
8. Compare the recovered contents with the original.

The demonstration should verify that the recovered payload matches
the original file.

---

## 11. Limitations

- Image capacity depends on available RGB channels.
- WAV processing supports uncompressed integer PCM, not floating-point audio.
- TXT processing uses detectable zero-width Unicode markers.
- PDF payloads are stored as attachments.
- DOCX payloads are stored as additional ZIP entries.
- Some document applications may remove unreferenced DOCX entries.
- Password-protected payloads cannot be recovered without the correct password.
- Encryption does not guarantee that embedded data is undetectable.
- CRC32 is a corruption check and is not a cryptographic security mechanism.

---

## 12. Future Enhancements

The following items are stretch goals and are not part of the current
core implementation:

### Video Steganography

- Frame-based payload embedding.
- Video metadata and stream analysis.
- Capacity estimation.
- Lossless output validation.

### Archive and Container Forensics

- Nested archive inspection.
- Extra-file detection.
- ZIP structure and metadata inconsistency detection.
- Additional container formats.

### Further Improvements

- Expand the common plugin interface to support automatic discovery
  of analysis, embedding and extraction operations.
- Add more file formats.
- Improve forensic reporting.
- Expand real-world carrier testing.

---

## 13. Project Scope

The main project focuses on two capabilities:

1. Digital forensic analysis of supported media formats.
2. Multi-format steganography with optional password protection.

Video and archive processing are planned stretch goals.

---

## 14. Author

**Project:** Multi-Format Steganography and Digital Forensics Toolkit

**Repository:** https://github.com/26je0585/infosec-toolkit

Developed as an academic project.
