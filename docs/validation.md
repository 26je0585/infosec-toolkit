# Validation record

This record describes the current completed source tree. Test counts and resource measurements are environment-specific; do not treat one platform's result as proof that every Windows/Python combination has been exercised.

## Automated validation in this package-preparation environment

Environment: Linux container, Python 3.13.5, Pillow 13.0.0, NumPy 2.5.5, pypdf 7.4.2, python-docx 1.2.0, cryptography 51.0.1, Rich 14.x and imageio-ffmpeg 0.6.0.

Commands:

```bash
python -m compileall -q infosec_toolkit tests
python -m pytest -q
python -m infosec_toolkit --help
```

Latest result before packaging: **238 passed, 0 failed**. The suite covers:

- Dynamic plugin discovery, plugin-load warnings, detection priority, content-based detection and payload format separation.
- PNG/BMP/JPEG/TXT/PDF/DOCX/ZIP/MP4/MOV/MKV/WebM/AVI format detection, including renamed carrier files and binary/text boundary cases.
- PNG tRNS transparency in palette/grayscale/RGB modes; image metadata retention; 24/32 RGB/RGBA bit planes; image LSB analysis across bit planes 0–7, RGB/BGR, alpha, row/column orders and MSB/LSB packing; channel-XOR visual exports.
- WAV RIFF/LIST/INFO/Broadcast-WAV chunks, PCM widths, sample-rate checks, amplitude/spectral/frequency statistics, echo/phase/noise indicators, bounded analysis and interleaved stereo LSB scans.
- TXT Unicode, zero-width, bidi, confusables, homoglyphs, whitespace and nonstandard control characters.
- PDF white/invisible/tiny/off-page text indicators, annotations, forms, JavaScript/open-action/revision data and bounded attachment inspection.
- DOCX body/header/footer/notes/comments Unicode analysis, hidden text, fonts/styles, tracked changes, package structure and custom payload content-type compatibility.
- TXT 1.5 MB payload recovery; large/compressible DOCX round trips; encrypted and plain round trips; version-1 compatibility; AES-GCM tamper and wrong-password handling; size/capacity limits.
- ZIP member/CRC/header consistency, encrypted-member skipping, nested archive bounds, prefix/gap/trailing ranges, future timestamps and archive payload round trips.
- Video frame/container/audio analysis, sampled-frame export, plain/protected frame-LSB round trips, keyed placement and lossy re-encode survival comparison.
- Unsafe filename rejection, output-exclusive creation, terminal escape sanitisation, report overwrite prevention, plugin warnings and one-line CLI error handling.

## Sample and compatibility checks

The repository includes PNG, BMP, WAV, TXT, PDF, DOCX, ZIP and MKV sample carriers. The WAV sample contains `LIST/INFO` metadata and an unknown RIFF chunk. The MKV sample includes an audio stream and is encoded losslessly for repeatable frame analysis.

DOCX payload output was opened and converted to PDF with LibreOffice headless in this environment. This confirms the package opens in LibreOffice; Microsoft Word desktop was not available and has not been independently verified.

Video tests generated FFV1 media and exercised a lossy H.264 re-encode comparison. Results apply to the tested fixtures and do not guarantee survival or failure for every codec or encoder setting.

The compact report and CLI menu were smoke-tested. The menu exits cleanly when terminal input reaches EOF (for example, when input is piped or the terminal closes). The terminal default omits raw arrays/histograms; JSON reports retain full structured results. LSB visual/byte-stream and video frame-preview exports are opt-in.

## External tools and platform boundaries

- ExifTool is optional. Its mock/absence handling is tested, but ExifTool was not installed in this environment, so a live invocation remains **not verified**. Run `exiftool -ver` and then analyse a sample with ExifTool enabled on a machine where it is installed.
- Microsoft Word desktop was not available; perform the final DOCX open/save check in Word on Windows.
- The latest user-reported Windows run on the preceding package produced 204 passed and one symlink test skipped because symlink creation was unavailable. The current expanded source has additional tests; re-run the full current suite on Windows after installing this package.
- The symlink safety test is covered in the Linux environment. A Windows run may skip it if the account or Developer Mode policy does not permit creating symlinks.
- The signature scanner is a bounded triage tool, not a full replacement for binwalk or specialist forensic suites.

## Known technical limits

- PDF text extraction is not OCR; image-only pages may have no extractable text.
- Analysis limits are explicit. Large WAV files are analysed over a capped sample window; video frame statistics and audio measurements are sampled and bounded.
- Video payload embedding emits lossless FFV1 `.mkv`. Lossy re-encoding can alter frame LSBs and destroy payloads.
- JPEG analysis is read-only; embedding/extraction is refused.
- Text zero-width steganography is detectable by Unicode analysis.
- Unencrypted legacy packages use CRC32, not cryptographic authentication. Use password protection where authenticated integrity is required.
- Password-protected carriers contain a sequential bootstrap/header; this is an acknowledged format trade-off and is documented for demonstration.
- Rewriting Git history to erase the accidentally committed local `~/` virtual-environment export requires a coordinated history rewrite and force-push. The cleanup script removes it from the current index; earlier commit objects remain unless history is rewritten.
