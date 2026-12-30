# Multi-Format Steganography and Digital Forensics Toolkit

A Python command-line application for content-based media identification, forensic triage, steganography, and payload recovery. A dynamic plugin manager discovers format plugins at runtime. The terminal presents a compact human-readable summary by default; full technical findings remain available as JSON and optional exports.

> **Interpretation:** This toolkit reports forensic indicators, not verdicts. A marker, unusual statistic, hidden character, appended byte range, or signal anomaly is a lead for human review—not proof of concealment, tampering, or malicious activity.

## What it does

### Content-based identification and plugins

- Identifies files from signatures and structural checks instead of trusting file extensions alone. Image analysis includes PNG, BMP, JPEG, GIF, TIFF and WebP; GIF/TIFF/WebP are read-only and analyse frames within a frame/pixel budget, with LSB metrics for multi-frame files.
- Dynamically discovers plugins below `infosec_toolkit/plugins/` through a common interface (`supported_formats`, `detect_format`, `analyze`, `embed`, `extract`).
- Routes payload operations through plugins; no per-format dispatch table is required in the payload processor.
- Separates analysis formats from payload-capable carrier formats. JPEG is analysis-only. ZIP and supported video formats provide analysis and payload operations.
- Records and displays plugin import, registration, and file-detection warnings.

### Supported analysis formats

| Format | Analysis highlights | Payload operations |
|---|---|---|
| PNG | Dimensions, colour mode, transparency, metadata, pixel/channel statistics, histograms, entropy, RGB bit planes, interleaved/bit-order LSB scans, chi-square LSB pair screening, PNG chunks/CRCs and appended data | Embed and extract |
| BMP | Dimensions, DIB/file-header fields, row stride, pixel offset, colour/channel statistics, bit planes, LSB scans and trailing data | Embed and extract |
| JPEG | Marker and segment structure, EXIF/metadata, bounded LSB/signature indicators and data after EOI | Analysis only |
| GIF | Pixel/channel statistics, transparency, metadata, block-structure and trailing-data checks; per-frame LSB screening within budget | Analysis only |
| TIFF | Pixel/channel statistics, EXIF/metadata, directory/data-offset and trailing-data checks; per-page LSB screening within budget | Analysis only |
| WebP | Pixel/channel statistics, metadata, RIFF declared-size check; per-frame LSB screening within budget | Analysis only |
| WAV | RIFF chunks, LIST/INFO and Broadcast-WAV metadata, PCM properties, amplitude/RMS/peak/clipping, FFT, spectral centroid/rolloff, band energy, spectrogram, echo/repetition, phase/noise indicators, per-channel and interleaved LSB scans | Embed and extract |
| TXT/MD/CSV/JSON | Encoding, character/word/line counts, zero-width characters, bidi controls, homoglyph/confusable characters, mixed scripts, unusual whitespace, ESC and other control characters | Embed and extract using zero-width Unicode markers |
| PDF | Metadata, pages, text statistics, white/invisible/tiny/off-page text indicators, annotations/comments, forms, attachments, bounded attachment inspection, JavaScript/open-action and revision indicators | Embed and extract using a file attachment |
| DOCX | Metadata, body/header/footer/notes/comments, hidden and white/tiny text, Unicode tricks, tracked changes, fonts/styles, hyperlinks, bookmarks, embedded objects, relationships and package structure | Embed and extract using a typed custom package part |
| ZIP | Member listing, bounded leading-byte file-signature checks, CRC checks, encrypted-member reporting, duplicate/suspicious names, timestamps, compression ratios, symlinks, nested archives, prefix/gap/trailing byte ranges and central/local-header checks | Embed and extract using a dedicated archive member |
| MP4/MOV/MKV/WebM/AVI | Codec/container metadata, dimensions, duration/frame rate, sampled frame statistics, frame-LSB scans, audio-stream indicators and container structure | Embed and extract using lossless FFV1 Matroska output |

### Image inspection exports

- `--bit-planes DIR` exports eight bit planes for each RGB channel. Add `--include-alpha-plane` to include alpha when present.
- `--lsb-views DIR` exports RGB/BGR (and optional RGBA/BGRA) LSB visualisations, packed candidate streams in MSB-first/LSB-first order, and channel-XOR comparison views.
- Image analysis scans bounded samples across source bit planes 0–7, RGB/BGR order, row/column traversal, and both packed bit orders. These are candidate searches, not a guarantee that every possible steganographic algorithm is detected.

### Audio and video inspection

- WAV analysis processes the complete recording in bounded windows (100,000 frames per window by default, up to eight channels). This keeps memory use predictable without stopping after the first few seconds; the report records the window size and count.
- `--spectrogram path.png` exports a WAV spectrogram through the audio plugin.
- Video analysis counts LSBs and scans for markers in every frame within the budget (20,000 frames and 2,000,000,000 pixels by default; marker scan reads the first 1,000,000 channel values of each frame). Colour statistics are shown for 12 evenly spaced frames. Audio is decoded up to 600 seconds. Skipped portions are reported. Budgets can be changed with `INFOSEC_MAX_VIDEO_FRAMES`, `INFOSEC_MAX_VIDEO_PIXELS`, `INFOSEC_MAX_VIDEO_AUDIO_SECONDS`, `INFOSEC_MAX_IMAGE_FRAMES` and `INFOSEC_MAX_IMAGE_FRAME_PIXELS`.
- `--video-frames DIR` exports up to 12 evenly spaced PNG frame previews for human browsing.
- Lossless video embedding writes `.mkv` using FFV1; `verify-video` compares recovery before and after a supplied re-encode. LSB data is normally fragile under lossy video compression.

### Compact terminal reports

Normal analysis prints a focused terminal report with clearly separated sections:

1. **File overview** — file identity and relevant format facts.
2. **Flag candidates** — explicit `FLAG{...}` strings found in the analysed text and metadata fields. Candidates are indicators to verify, not proof by themselves.
3. **Key findings** — review points such as appended data, its byte offset, and a short printable preview when the trailing content is safely readable.
4. **Interpretation reminder** — indicators require human review and are not proof of concealment or tampering.

The compact view avoids dumping full histograms, raw sample arrays, page text, and large per-frame structures. Save `--report report.json` for the complete structured findings or `--text-report report.txt` for a readable report. The compact findings summary remains visible in the terminal when either file is saved. Add `--full-report` when you explicitly want the detailed report printed in the terminal as well.

## Payload formats and protection

| Carrier | Method | Important limits/notes |
|---|---|---|
| PNG/BMP | RGB LSB | PNG transparency is preserved. BMP payload embedding accepts 24-bit RGB BMP only; palette, grayscale and 32-bit BMP carriers are rejected rather than silently changing their pixel mode or dropping alpha. |
| WAV | One LSB per integer PCM sample | Supports 8/16/24/32-bit PCM; rejects unsupported encodings and insufficient capacity. |
| TXT-family | Zero-width Unicode package markers | 2 MiB payload limit and 64 MiB encoded-carrier limit; detectable by Unicode-aware inspection. |
| PDF/DOCX | Embedded attachment/custom package part | Payload bytes are stored without recompression where required for reliable recovery; document and attachment processing are bounded. Supported image attachments and DOCX media images receive nested image analysis. |
| ZIP | Dedicated stored member | Archive input/expanded-size/entry counts are bounded. Unencrypted members receive a bounded full-content signature scan; image members and nested image members are passed through the image forensics plugin. Encrypted or over-budget items are reported as skipped. |
| Video | Frame LSB; lossless FFV1 output | 16 MiB payload limit; output is Matroska `.mkv`. Input video, frame count, pixels per frame and audio scan have explicit limits. |

The common payload workflow supports optional password protection:

- Argon2id derives key material from the password and a fresh random salt.
- AES-256-GCM encrypts and authenticates the payload envelope.
- The 16-byte salt, 12-byte nonce, version and KDF parameters are stored and authenticated.
- Argon2id derives master key material and HKDF-SHA256 separates encryption and placement keys. AES-256-GCM authenticates the envelope, including its header, salt and nonce.
- New protected PNG/BMP carriers use image transport version 4. An AES-CTR deterministic CSPRNG with unbiased rejection sampling selects unique individual channel positions (one bit per channel), not eight-channel blocks. The compact locator, ciphertext length, salt and nonce remain sequential so extraction can locate the versioned envelope; the package header, filename and encrypted body are distributed through the selected individual positions.
- Protected video continues to use version 3 and its established unique eight-channel-block placement. Existing version-1, version-2 and version-3 encrypted carriers remain readable with their original layouts.
- Unsafe names are rejected and output files are created exclusively (no overwrite).
- `extract --require-encrypted` refuses plaintext packages rather than silently accepting a carrier that has been swapped for an unprotected one.

CRC32 is retained in the legacy unencrypted package to detect accidental corruption. It is not a cryptographic authenticator; AES-GCM provides authenticated integrity for protected payloads.

Dependency security notes are maintained in [`docs/dependency-security.md`](docs/dependency-security.md). Pillow CVE-2026-137940 currently affects the optional `ImageMath` integer divide/modulo path; this project does not import or call `PIL.ImageMath`. No fixed Pillow release is available as of 27 December 2026, so the project records the exposure and will take the first upstream fixed release rather than pinning to an unreleased version.

## Installation

Python 3.10 or newer is required. FFmpeg is supplied by `imageio-ffmpeg` for the optional video plugin. ExifTool is optional for extra metadata fields.

### Windows PowerShell

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m infosec_toolkit --help
```

Run with the virtual-environment interpreter directly. This avoids shell activation-policy issues.

### Linux / WSL

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m pip install -r requirements-dev.txt
python -m infosec_toolkit --help
```

Editable install (optional):

```bash
python -m pip install -e .
infosec-toolkit --help
```

## CLI quick start

### Analyse a photo, audio file, document or archive

```powershell
python -m infosec_toolkit analyze samples/embedding/carriers/sample.png --no-exiftool
python -m infosec_toolkit analyze samples/embedding/carriers/sample.wav --no-exiftool
python -m infosec_toolkit analyze samples/embedding/carriers/sample.pdf --no-exiftool
python -m infosec_toolkit analyze samples/embedding/carriers/sample.docx --no-exiftool
python -m infosec_toolkit analyze samples/embedding/carriers/sample.zip --no-exiftool
python -m infosec_toolkit analyze samples/embedding/carriers/sample.mkv --no-exiftool --video-frames outputs/sample-video-frames
```

A file can also be analysed using the original shorthand:

```powershell
python -m infosec_toolkit samples/embedding/carriers/sample.png
```

### Export deeper image/audio/video views

```powershell
python -m infosec_toolkit analyze photo.png --bit-planes outputs/bit-planes --include-alpha-plane
python -m infosec_toolkit analyze photo.png --lsb-views outputs/lsb-views --include-alpha-plane
python -m infosec_toolkit analyze recording.wav --spectrogram outputs/recording-spectrum.png
python -m infosec_toolkit analyze samples/embedding/carriers/sample.mkv --video-frames outputs/video-frames
```

### Save complete findings

```powershell
python -m infosec_toolkit analyze photo.png --report reports/photo.json --text-report reports/photo.txt
python -m infosec_toolkit analyze photo.png --full-report
```

### Embed and extract

```powershell
python -m infosec_toolkit embed samples/embedding/carriers/sample.png samples/embedding/payloads/secret_message.txt --output outputs/embedded.png
python -m infosec_toolkit embed samples/embedding/carriers/sample.png samples/embedding/payloads/secret_message.txt --output outputs/embedded-protected.png --encrypt
python -m infosec_toolkit extract outputs/embedded-protected.png --output-dir outputs/extracted --carrier-dir outputs/carriers --require-encrypted

# Optional: choose a recovered filename
python -m infosec_toolkit extract outputs/embedded-protected.png --output-dir outputs/extracted --carrier-dir outputs/carriers --output-name participant-copy.txt --require-encrypted
```

A successful extraction keeps the recovered file and the input carrier copy separate:

```text
outputs/
├── extracted/   # recovered secret message/files
└── carriers/    # byte-for-byte copies of the carrier files used for extraction
```

The password is requested through hidden terminal input. Use a new output carrier path; existing carrier files are never overwritten. Extraction restores the embedded filename in `outputs/extracted` by default and also saves a separate byte-for-byte copy of the input carrier in `outputs/carriers`. The carrier copy and recovered payload always go into separate directories; the source carrier is never moved or modified. If either filename already exists, a numbered suffix such as `secret (2).txt` or `carrier (2).png` is chosen instead of overwriting it. Use `--output-name recovered-copy.txt` to choose a recovered filename explicitly; it must be a simple filename (not a path), and an existing target is never overwritten. Use `--carrier-dir DIR` to choose a different directory for carrier copies. Only the carrier file itself is copied—no directory trees are merged. The prompt refuses non-interactive stdin to avoid accidentally echoing a password.

### Compare video after re-encoding

```powershell
python -m infosec_toolkit embed input.mp4 payload.txt --output outputs/embedded-lossless.mkv --encrypt
python -m infosec_toolkit verify-video outputs/embedded-lossless.mkv reencoded.mkv --report reports/video-reencode-check.json
```

A protected original prompts for its password. The comparison reports whether the recovered payload hash survived the supplied re-encode; it does not imply all codecs or settings behave alike.

### Interactive menu

```powershell
python -m infosec_toolkit
```

The menu separates analysis formats from payload-capable formats, offers detailed analysis output and includes video re-encoding verification. On interactive terminals, long analysis stages display a progress indicator. `--version` prints the installed CLI version.

## Project structure

```text
infosec-toolkit/
├── README.md
├── pyproject.toml
├── requirements.txt          # Runtime dependencies
├── requirements-dev.txt      # Test dependencies
├── .github/workflows/tests.yml
├── .gitignore
├── scripts/
│   ├── apply_sample_layout_update.sh
│   └── remove-committed-local-venv.ps1
├── infosec_toolkit/
│   ├── cli.py
│   ├── payload_cli.py
│   ├── core/                 # Detection, codecs, crypto, safety, reporting
│   └── plugins/
│       ├── image/
│       ├── audio/
│       ├── document/
│       ├── archive/
│       └── video/
├── tests/
├── samples/
│   ├── extraction/            # Practice exercises 01–10
│   ├── embedding/
│   │   ├── carriers/          # Original carrier files for embedding demos
│   │   └── payloads/          # Payload files for embedding demos
│   └── analysis/              # Practice exercises 11–20
└── docs/
    ├── practice/
    │   ├── SOLUTIONS.md
    │   ├── ANSWER-KEY.txt
    │   └── README.md
    ├── architecture.md
    ├── algorithms.md
    ├── demonstration.md
    ├── validation.md
    ├── audit-remediation.md
    └── dependency-security.md
```

## Safety and known limits

- This is a forensic triage and academic steganography toolkit, not a malware scanner or proof of authorship/tampering.
- The image LSB/signature scan, audio indicators and video frame scan are bounded. Unknown or novel embedding algorithms may not be detected.
- PDF text inspection is not OCR. Image-only pages can have no extractable text.
- Encrypted PDF content is not decrypted by analysis. Attachment inspection is size-bounded and unsupported compressed streams are reported rather than expanded without limit.
- ZIP and DOCX are inspected without extracting untrusted members to arbitrary file paths. Nested archive recursion has depth and byte budgets.
- Video analysis is bounded by frame, pixel and audio budgets. Video payloads use lossless FFV1 output; lossy re-encoding may destroy them.
- WAV analysis streams the complete recording in bounded windows. LSB, echo and noise findings are heuristic indicators, not proof. Echo detection skips strongly tonal windows and lags below about 1 ms.
- Images over 8 MiB inside containers, documents over 50 MB and encrypted content are not analysed. PDF text inspection is not OCR. Encrypted PNG/BMP payloads are recognised by their locator but not decrypted.
- ExifTool is optional. Install it separately and put `exiftool` on `PATH` to enable the live external metadata check.
- Microsoft Word itself is not bundled. DOCX output is checked with standard package readers; perform one final open/save check in Word on the target Windows environment before submission.
- Third-party plugins can be installed using the `infosec_toolkit.plugins` Python entry-point group. Plugin modules are imported and executed as code; install only plugins from trusted publishers.

## Git hygiene after earlier local-environment export

The repository ignore rules exclude the accidental root `~/` export and virtual environments. On a working clone that still has the previously committed environment, run this once before committing:

```powershell
.\scripts\remove-committed-local-venv.ps1
git ls-files -- '~/**'
```

The second command should print nothing. The files are removed from the current Git index/commit, but are still present in older Git history unless history is separately rewritten. History rewriting changes commit IDs and requires a coordinated force-push; do not do it without checking collaborators and backups.

## Validation

See [docs/validation.md](docs/validation.md) for exact test results, platform notes, external-tool limitations and remaining manual checks. See [docs/architecture.md](docs/architecture.md), [docs/algorithms.md](docs/algorithms.md) and [docs/demonstration.md](docs/demonstration.md) for implementation details and repeatable sample workflows.
