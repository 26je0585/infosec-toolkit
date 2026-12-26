# Algorithms and data layouts

Analysis outputs are indicators. They require human review and do not independently prove hidden data, tampering or malicious intent.

## Image analysis and payloads

### Payload package

PNG/BMP carriers store package bits in eligible RGB channel LSBs. PNG alpha is retained without being used for the payload. BMP embedding accepts 24-bit RGB only and rejects palette, grayscale and 32-bit/alpha BMP inputs with a clear explanation rather than silently changing their pixel mode. The processor checks capacity before writing and rejects multi-frame/unsupported high-bit-depth input when a safe preservation path is unavailable. PNG palette/grayscale/RGB transparency is expanded to RGBA before writing, retaining the alpha values.

### Forensic bit-plane and LSB views

The image plugin calculates eight bit planes for each RGB channel and, where requested, alpha. It includes a classic even/odd value-pair chi-square screening statistic for potential LSB replacement equalisation; the p-value is a statistical lead only and can also be high for natural images. It scans bounded sequences from each source bit index (0–7) using:

- Individual R/G/B channels.
- Interleaved RGB and BGR orders, plus RGBA/BGRA when alpha is present.
- Row-major and column-major traversal for RGB/BGR.
- MSB-first and LSB-first byte packing.

The `--lsb-views` export writes black/white bit visualisations, candidate packed byte streams and R XOR G, R XOR B, and G XOR B views. It never modifies the source image. Signature/text matches are candidate leads; natural image data can generate false positives.

### Encrypted image placement

The encrypted package prefix—package header, filename and encryption bootstrap (envelope header, salt, nonce)—is placed sequentially so extraction can discover and authenticate it. The encrypted body is distributed through reproducible keyed positions. Argon2id derives master key material. Version 1 uses the legacy master-key schedule; version 2 uses HKDF-SHA256 with distinct context labels and an HMAC-SHA256 Feistel permutation; version 3 uses separately labelled HKDF-SHA256 keys, AES-256-GCM, and a deterministic AES-CTR CSPRNG. The v3 generator uses unbiased rejection sampling and a partial Fisher-Yates shuffle to select unique channel blocks without replacement. Its seed is derived from the password and per-envelope random salt, so extraction regenerates the same positions. Version 1 and version 2 encrypted carriers remain readable.

### Read-only image formats

The image plugin identifies GIF87a/GIF89a, classic TIFF and BigTIFF byte-order signatures, and RIFF/WEBP form headers from file content. GIF, TIFF and WebP use Pillow for decoded pixel/channel statistics, metadata and frame counts. Multi-frame files report frame count, but the pixel/channel/LSB metrics currently describe only the first frame. WebP also compares the RIFF declared length with the physical file size and reports a size mismatch as a structural indicator. These formats are analysis-only: deep container-specific parsing and payload embedding are not claimed.

## WAV audio analysis and payloads

Payload embedding uses one LSB per integer PCM sample. 8-, 16-, 24- and 32-bit PCM are supported; floating-point and unsupported WAV encodings are rejected. The interleaved stream is preserved in frame/channel order. Capacity and carrier-size checks run before output creation.

Analysis reports full WAV metadata and duration while decoding at most the configured sample window (default 100,000 frames and eight channels). It calculates amplitude/RMS/peak/clipping/zero crossings, FFT dominant frequencies, spectral centroid/rolloff, frequency-band energy, spectral flatness, bounded LSB streams, windowed noise-floor changes, phase/reversal cues, echo/repetition candidates and channel relationships. Stereo interleaved sample scans complement the separate-channel scans. Heuristics can be affected by music, speech, silence and ordinary edits.

The spectrogram exporter uses a short-time Fourier transform and is owned by the audio plugin, not the image plugin.

## TXT carriers

The package bytes and original filename are encoded between zero-width Unicode delimiters. U+200B represents a zero bit and U+200C a one bit, written most-significant bit first. The processor supports UTF-8 and BOM-marked UTF-16, a 2 MiB payload limit and a 64 MiB encoded carrier limit. This technique is detectable by Unicode inspection.

## PDF and DOCX carriers

PDF payloads are stored as embedded-file attachments. Attachment analysis applies per-item and total expansion budgets and does not execute attachment content or JavaScript. PDF text indicators include invisible rendering modes, tiny text, white fill and text positioned outside the page box; these are indicators, not definitive proof.

DOCX payloads are stored as an additional `.ifspayld` package member using `ZIP_STORED`, with an explicit `[Content_Types].xml` declaration. The document body remains intact. DOCX inspection is bounded and examines body/header/footer/footnotes/endnotes/comments, Unicode tricks, hidden and white/tiny text, comments, tracked changes, fonts/styles, embedded objects, relationships, ZIP CRC status and unreferenced members.

Microsoft Word can rewrite or strip unknown parts when a document is edited/saved. The project validates the package with Python/LibreOffice-compatible readers; a final Word desktop check is still recommended on Windows.

## ZIP archive analysis and payloads

The ZIP analysis plugin reports member names, sizes, compression methods, bounded leading-byte signatures for file types stored inside members, CRC outcomes, encrypted-member skips, duplicate names, suspicious paths, symlinks, future/unusual timestamps, compression ratios, nested archives, prefix/gap/trailing byte ranges and local-header/central-directory inconsistencies. The signature check reads only a small prefix from each reported, unencrypted member and never extracts files to disk. Nested archive analysis has a maximum depth and aggregate byte budget. Encrypted members are listed and skipped for CRC/signature reads; analysis continues on other members.

ZIP payload embedding adds a dedicated stored member. It does not extract archive members to disk during analysis. Archive size, entry count and expanded bytes are bounded.

## Video analysis and payloads

The video plugin uses FFmpeg through `imageio-ffmpeg` to identify metadata, sample frames, compute RGB/luma statistics, scan frame LSB streams, inspect container structure and decode a bounded audio segment (currently limited to the configured first segment). Frame sampling, audio duration, total file size, frame count and pixels per frame are bounded.

Payload embedding writes a new Matroska `.mkv` carrier with FFV1 lossless video. A plain package is placed sequentially across frame RGB LSBs. Protected data uses the common authenticated envelope and a frame-derived placement key. Version 3 uses the AES-CTR CSPRNG with unbiased sampling to choose unique channel blocks; version 1/2 carriers continue to use their original HMAC Feistel placement. Extraction regenerates the same locations. The capacity estimate is approximate and excludes alignment/header overhead. Lossy re-encoding commonly alters LSB values; `verify-video` compares the payload hashes for one supplied original/re-encoded pair.

## Legacy package and integrity

The unencrypted fixed header uses struct format `>8sBHQI` (23 bytes):

| Field | Size | Meaning |
|---|---:|---|
| Magic | 8 bytes | `IFSPAYLD` |
| Version | 1 byte | Legacy unencrypted package version 1 |
| Filename length | 2 bytes | UTF-8 filename byte count |
| Payload length | 8 bytes | Stored payload byte count |
| CRC32 | 4 bytes | Accidental-corruption check |

The header is followed by the UTF-8 filename and payload bytes. CRC32 is not cryptographic authentication. AES-GCM is used for authenticated encrypted packages.

## Encrypted envelope

The encrypted envelope stores magic/version, ciphertext length and fixed Argon2id parameters, followed by a random 16-byte salt, random 12-byte nonce and AES-GCM ciphertext/tag. Header, salt and nonce are authenticated as associated data. KDF costs are validated against supported fixed values before key derivation. Version 2 derives separate encryption and placement keys with its original HKDF-SHA256 context labels and retains the HMAC Feistel placement algorithm. Version 3 uses new HKDF-SHA256 context labels; its placement key drives an AES-CTR deterministic CSPRNG and unbiased partial Fisher-Yates selection. Versions 1 and 2 are kept readable for backward compatibility.

## Detection and reporting

Format detectors validate signatures and basic structure before selection. A mostly printable text fallback can accept text beginning with bytes such as `BM` or `PK`; NUL-heavy binary data is not treated as ordinary text. ZIP logical-end detection and signature scanning are bounded triage operations, not a full binwalk replacement.

The default terminal view shows format-specific facts, an overall assessment, checks performed/not run, bounded-analysis notes and a concise list of indicators. A plugin can add optional `report_summary` (mapping or label/value pairs) and `review_points` (severity/message pairs or dictionaries) to its analysis result; the central formatter sanitises and renders these without a format-specific core change. Complete findings and offsets are available in JSON; image bit-plane/LSB images and video frame previews are exported only when requested.
