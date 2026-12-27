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

New password-protected PNG/BMP carriers use image transport version 4. Argon2id derives master key material from the password and a random per-envelope salt; HKDF-SHA256 creates distinct AES-GCM and position-generator keys. AES-256-GCM authenticates the encrypted package. The sequential 40-byte locator contains a fixed 8-byte version-4 marker, ciphertext length, 16-byte salt and 12-byte nonce. This locator is intentionally visible: it lets the extractor recognise the protected layout without guessing. It is not intended to conceal that a protected payload exists. The package header, wrapper filename and encrypted body are encoded into bits and distributed across unique individual RGB channel positions after the locator. The position schedule is regenerated from the same password-derived key using an AES-CTR deterministic CSPRNG, unbiased rejection sampling and a partial Fisher-Yates sample without replacement. Unlike the older image layout, version 4 chooses individual channel positions, not one eight-channel block per payload byte.

Compatibility is preserved: version 1 uses the legacy master-key schedule; version 2 uses its original HKDF labels and HMAC-SHA256 Feistel permutation; version 3 uses separate HKDF labels and an AES-CTR CSPRNG to select unique eight-channel blocks. Existing version 1, 2 and 3 image carriers remain readable. Video protected payloads continue to use version 3 so the video transport remains compatible with existing version 3 carriers.

Analysis recognises the version 4 locator in PNG/BMP files and reports that a protected payload is present. It does not decrypt or inspect it. Extraction authenticates the small wrapper header before sampling the full position set, so a forged length is rejected cheaply.

### Read-only image formats

The image plugin identifies GIF, classic TIFF/BigTIFF and RIFF/WebP from content. GIF blocks, TIFF directories and data offsets, and the WebP RIFF length are walked to find trailing data. Frames of multi-frame files are analysed within a budget (64 frames and 100,000,000 pixels by default) and skipped frames are reported; histograms and bit planes describe frame 1. These formats are analysis-only.

## WAV audio analysis and payloads

Payload embedding uses one LSB per integer PCM sample. 8-, 16-, 24- and 32-bit PCM are supported; floating-point and unsupported WAV encodings are rejected. The interleaved stream is preserved in frame/channel order. Capacity and carrier-size checks run before output creation.

Analysis covers the complete recording in bounded windows (100,000 frames each, up to eight channels). It calculates amplitude/RMS/peak/clipping/zero crossings, frequency measures, spectral flatness, LSB streams, noise-like segments, phase cues, repetition candidates and channel relationships. Echo evidence requires an autocorrelation peak that survives linear-prediction whitening. These are heuristics; music, speech and ordinary edits can affect them.

The spectrogram exporter uses a short-time Fourier transform and is owned by the audio plugin, not the image plugin.

## TXT carriers

The package bytes and original filename are encoded between zero-width Unicode delimiters. U+200B represents a zero bit and U+200C a one bit, written most-significant bit first. The processor supports UTF-8 and BOM-marked UTF-16, a 2 MiB payload limit and a 64 MiB encoded carrier limit. This technique is detectable by Unicode inspection.

## PDF and DOCX carriers

PDF payloads are stored as embedded-file attachments. Attachment analysis applies per-item and total expansion budgets and does not execute attachment content or JavaScript. Supported image attachments are passed to the image plugin within the same bounded nested-image limits. PDF text indicators include invisible rendering modes, tiny text, annotations, white fill and text positioned outside the page box; these are indicators, not definitive proof. The pypdf reader's declared-stream and decompression ceilings are temporarily raised only within the toolkit's own 128 MiB attachment bound.

DOCX payloads are stored as an additional `.ifspayld` package member using `ZIP_STORED`, with an explicit `[Content_Types].xml` declaration. The document body remains intact. DOCX inspection is bounded and examines body/header/footer/footnotes/endnotes/comments, Unicode tricks, hidden and white/tiny text, comments, tracked changes, fonts/styles, embedded objects, relationships, ZIP CRC status and unreferenced members. Image parts under `word/media/` are analysed by the image plugin with per-image, count and total-byte limits; skipped image analysis is recorded.

Microsoft Word can rewrite or strip unknown parts when a document is edited/saved. The project validates the package with Python/LibreOffice-compatible readers; a final Word desktop check is still recommended on Windows.

## ZIP archive analysis and payloads

The ZIP analysis plugin reports member names, sizes, compression methods, bounded full-content embedded-signature scans for unencrypted members, CRC outcomes, encrypted-member skips, duplicate names, suspicious paths, symlinks, future/unusual timestamps, compression ratios, nested archives, prefix/gap/trailing byte ranges and local-header/central-directory inconsistencies. Signature scanning is capped by per-member size, aggregate bytes and member count. Supported images in top-level and nested ZIP/JAR members are analysed by the normal image plugin under separate per-image/count/aggregate budgets. Nested archive depth and byte limits are explicit in the report; encrypted and over-budget items are recorded as skipped. Files are analysed in private temporary directories and are never extracted to archive-controlled paths.

ZIP payload embedding adds a dedicated stored member. It does not extract archive members to disk during analysis. Archive size, entry count and expanded bytes are bounded.

## Video analysis and payloads

The video plugin uses FFmpeg through `imageio-ffmpeg`. Within the frame and pixel budgets every frame receives LSB counting and a marker scan (first 1,000,000 channel values per frame); colour statistics are sampled from 12 frames of the analysed range. Audio is decoded as mono 16 kHz up to 600 seconds. Matroska segments are walked for truncation and trailing data. Skipped portions are reported.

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

The encrypted envelope stores magic/version, ciphertext length and fixed Argon2id parameters, followed by a random 16-byte salt, random 12-byte nonce and AES-GCM ciphertext/tag. Header, salt and nonce are authenticated as associated data. KDF costs are validated against supported fixed values before key derivation. Version 2 derives separate encryption and placement keys with its original HKDF-SHA256 context labels and retains the HMAC Feistel placement algorithm. Version 3 uses new HKDF-SHA256 context labels; its position key drives an AES-CTR deterministic CSPRNG and unbiased partial Fisher-Yates selection of channel blocks. Image transport version 4 uses a separate key label and the same deterministic generator to select individual channel positions. Versions 1, 2 and 3 remain readable for backward compatibility.

## Detection and reporting

Format detectors validate signatures and basic structure before selection. A mostly printable text fallback can accept text beginning with bytes such as `BM` or `PK`; NUL-heavy binary data is not treated as ordinary text. ZIP logical-end detection and signature scanning are bounded triage operations, not a full binwalk replacement.

The default terminal view shows format-specific facts, an overall assessment, checks performed/not run, bounded-analysis notes and a concise list of indicators. A plugin can add optional `report_summary` (mapping or label/value pairs) and `review_points` (severity/message pairs or dictionaries) to its analysis result; the central formatter sanitises and renders these without a format-specific core change. Complete findings and offsets are available in JSON; image bit-plane/LSB images and video frame previews are exported only when requested.
