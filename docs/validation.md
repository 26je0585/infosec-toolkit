# Validation record

This document records checks performed on the source package in the current development workspace. It distinguishes completed local tests from platform/external-tool checks that still require a separate machine.

## Automated validation in the current workspace

Environment: Linux container, Python 3.13.5, Pillow 12.3.0, NumPy 2.3.5, pypdf 5.9.0, python-docx 1.2.0, cryptography 46.0.4, Rich 15.0.0, imageio-ffmpeg 0.6.0 and pytest 9.0.2.

Commands:

```bash
python -m compileall -q infosec_toolkit tests
python -m pytest -q
python -m infosec_toolkit --version
```

Latest local run after the audit-remediation and read-only image-format pass: **263 passed, 0 failed**. The added regression coverage includes:

- Nested interleaved image LSB marker aggregation and compact-report visibility.
- PNG/WAV appended-data and embedded signature findings in the report.
- Oversized TXT encrypted-wrapper preflight before carrier decode/large string allocation.
- PDF/DOCX content-based dispatch when the carrier extension is renamed.
- PDF attachment stream extraction at the previous 32 MiB boundary and a 34 MiB PDF payload round trip.
- Version-3 authenticated envelope and deterministic, unique, keyed AES-CTR CSPRNG placement; version-1/version-2 backward compatibility.
- WAV marker scanning in a later bounded window and whole-file streaming analysis.
- Third-party plugin entry-point discovery and plugin-supplied report summaries/findings.
- PDF executable attachment and DOCX embedded-object reporting; ZIP member signatures.
- Image chi-square pair screening, GIF/TIFF/WebP content detection and read-only analysis, and document metadata/whitespace indicators.
- CLI version, interactive menu/video verification, and regression tests for full reports.
- Existing suite coverage for archive, document, image, audio, video, CLI, plugin, payload and safe-I/O behavior.

These results are from this development workspace and do not substitute for CI on a clean GitHub checkout or a fresh Windows environment.

## External tools and platform boundaries

- ExifTool is optional. Mock/absence handling is tested, but a live ExifTool invocation must be verified on a machine where `exiftool -ver` works.
- Microsoft Word desktop is not available in this environment. The DOCX output should receive a final open/save check in Word on Windows.
- Windows CI has been added under `.github/workflows/tests.yml`; its result is pending until the workflow runs on GitHub.
- A Windows test run must be performed on the exact release commit. A symlink safety test may be skipped when Windows permissions or Developer Mode do not allow symlink creation.
- The signature scanner is a bounded triage tool, not a full replacement for binwalk or specialist forensic suites.

## Known technical limits

- PDF text extraction is not OCR; image-only pages can have no extractable text.
- PNG/BMP LSB scanning is heuristic and bounded; novel embedding algorithms are not guaranteed to be detected. BMP payload embedding is limited to 24-bit RGB to avoid silent mode/alpha changes.
- Complete WAV recordings are analysed in bounded windows; windowing limits working memory but does not sample away later sections. Video frame analysis and its audio-stream segment remain bounded/sampled.
- JPEG, GIF, TIFF and WebP analysis is read-only; payload embedding/extraction remains limited to PNG/BMP. GIF/TIFF/WebP pixel/channel and LSB measurements cover the first frame only for multi-frame files; only WebP receives a basic RIFF size check, not full chunk-level forensic validation.
- Video payload embedding emits lossless FFV1 `.mkv`; lossy re-encoding can alter frame LSBs and destroy payloads.
- Text zero-width steganography is detectable by Unicode analysis.
- Unencrypted legacy packages use CRC32, not cryptographic authentication. Use password protection where authenticated integrity is required.
- ExifTool live metadata results and Microsoft Word compatibility are external validations, not claimed as completed by this workspace run.
- The existing Git history still contains a previously committed local virtual-environment export. Removing it from history requires a coordinated history rewrite and force-push; this is not part of this source-tree fix.
