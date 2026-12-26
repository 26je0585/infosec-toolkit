# Algorithms and byte layouts

This document describes the current implementation. Detection results are indicators and do not, by themselves, prove hidden data or tampering.

## Image carriers (PNG/BMP)

The unencrypted package is written bit-by-bit, most-significant bit first, into the least-significant bit of eligible RGB channel bytes. Alpha is not used. PNG and BMP are the only image payload carriers. JPEG is analysis-only.

For password-protected images, the package prefix containing the payload header, filename and encrypted-envelope bootstrap is sequential. The remaining ciphertext is distributed in blocks of eight RGB channel positions. Argon2id derives a master key from the password and 16-byte random salt; HKDF-SHA256 derives different keys using the context labels `INFosec-Toolkit-v2/aes-256-gcm` and `INFosec-Toolkit-v2/image-position`. An eight-round HMAC-SHA256 Feistel permutation plus cycle walking maps each payload byte to a reproducible unique block. The body positions can therefore be regenerated during extraction.

PNG text metadata, EXIF, ICC profile, DPI and selected colour/transparency fields are retained where Pillow supports them; BMP DPI is retained. APNG multi-frame and 16-bit PNG carriers are rejected for payload embedding because converting them to the supported 8-bit single-frame representation would silently discard information.

The analysis plugin can export 24 grayscale bit-plane images (R/G/B × bits 0–7) with `--bit-planes DIR`. It reports per-channel LSB statistics and performs a bounded printable-text/signature scan over packed channel LSBs.

## WAV carriers

Payload embedding uses one LSB per integer PCM sample. Supported sample widths are 8, 16, 24 and 32 bits; the least-significant byte of each little-endian sample is modified. Package bits are written most-significant bit first. IEEE floating-point and extensible WAV are rejected. The processor checks file size, sample format and available capacity before writing a new output file.

The forensic plugin enumerates RIFF chunks, parses common `LIST/INFO` fields and Broadcast-WAV `bext` metadata, and lists unknown chunk IDs. It calculates amplitude, RMS, peak, clipping, zero-crossing, FFT frequency, spectral centroid/rolloff, band energy and spectral-flatness values. Windowed autocorrelation looks for repeated-signal lag candidates from approximately 0.5 ms through 500 ms. Windowed RMS/spectral-flatness values estimate relative noise-floor changes, and adjacent windows are compared for possible phase discontinuities. Stereo channels are compared for correlation and relative delay. These are heuristic indicators; music, speech and ordinary edits can produce similar measurements.

A WAV spectrogram can be exported with `--spectrogram path.png`. The export uses a short-time Fourier transform with a 512-sample Hann window and 128-sample hop.

## TXT carriers

Payload bits and the package filename are represented using zero-width Unicode markers between start/end delimiters. Bits are encoded most-significant bit first using U+200B for zero and U+200C for one. UTF-8 and BOM-marked UTF-16 are supported. This representation is detectable through Unicode inspection and is limited to a 2 MiB payload and 32 MiB carrier.

## PDF and DOCX carriers

PDF payloads are stored as a named embedded-file attachment. DOCX payloads are stored as an additional ZIP package member using `ZIP_STORED`, avoiding the high-compression extraction defect where a very compressible payload could not be reconstructed from the expected byte stream. DOCX package inspection is bounded by entry count, expanded size and compression-ratio limits. Both methods are discoverable by container inspection.

PDF analysis inspects metadata, pages, annotations, forms, attachment names and bounded attachment content digests/signatures, JavaScript/open-action indicators, font resources, invisible text rendering mode (`3 Tr`), very small font sizes and incremental-revision markers. It does not execute JavaScript or attachments and does not perform OCR.

DOCX analysis examines body/header/footer/notes formatting, hidden text, white/tiny text, comments, tracked changes, fonts/styles, embedded objects, relationships, ZIP CRC results, unreferenced members and suspicious package paths. Findings are indicators for human review.

## Legacy payload package and checksum

The unencrypted package fixed header uses Python struct format `>8sBHQI` (23 bytes):

| Field | Size | Meaning |
|---|---:|---|
| Magic | 8 bytes | `IFSPAYLD` |
| Version | 1 byte | Currently 1 |
| Filename length | 2 bytes | UTF-8 byte count |
| Payload length | 8 bytes | Original file size |
| CRC32 | 4 bytes | Accidental-corruption check |

The header is followed by the UTF-8 filename bytes and the original payload bytes. CRC32 is not a cryptographic authenticator; anyone changing a payload can recompute it. AES-GCM authentication is used for protected packages.

## Encrypted envelope

The encrypted envelope fixed header uses `>8sBIIIBB` (23 bytes): magic `IFSPENC1`, version, ciphertext length, Argon2id memory cost (KiB), iteration count, lane count and reserved flags. It is followed by a 16-byte random salt, a 12-byte random nonce, and AES-GCM ciphertext including its 16-byte authentication tag. The complete header, salt and nonce are associated authenticated data. Fixed KDF parameters are checked before running Argon2id so untrusted carriers cannot request arbitrary resource costs.

Version 2 uses HKDF-SHA256 to separate encryption and position-selection keys. Version 1 decrypts using the historical direct Argon2id key for backward compatibility.

## File identification, signatures and archives

Format detectors validate actual file signatures and basic structure; a text fallback can therefore accept text beginning with `BM` or `PK` rather than treating those two characters alone as proof of an image/archive. ZIP logical-end scanning searches backward in bounded chunks for the end-of-central-directory record, which allows PDF/DOCX/archive appended-data checks to work when a large tail follows a valid container. The signature scanner is a bounded triage aid, not a full replacement for binwalk.

The ZIP plugin is read-only. It reports member names, sizes, CRCs, compression methods, duplicate/suspicious paths, symlink attributes, timestamps, compression ratios, `testzip()` CRC results and trailing bytes. It never extracts or executes archive members. JPEG analysis is also read-only and reports marker/segment information and data after the EOI marker.

## Analysis interpretation

LSB balance, printable LSB strings, bit-plane patterns, spectral flatness, autocorrelation peaks, relative noise floors, phase discontinuities, Unicode confusables and appended bytes are screening indicators. Benign files can produce unusual results. Findings need format-aware human review; this toolkit is not a malware scanner or a substitute for specialist forensic validation.
