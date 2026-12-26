# Validation record

This record describes the final prepared source bundle. Re-run the commands below after making local changes. Results are environment-specific; this record does not claim that every supported Windows/Python combination was run here.

## Automated checks

Environment used for this validation run: Linux container, Python 3.13.5, Pillow 12.3.0, NumPy 2.3.5, pypdf 5.9.0, python-docx 1.2.0 and cryptography 46.0.4.

```bash
python -m compileall -q infosec_toolkit tests
python -m pytest -q
```

Result for this prepared bundle: **205 tests passed**.

Coverage includes:

- Dynamic plugin discovery, import-failure isolation, plugin priority and an independently added test plugin.
- BMP/text signature ambiguity, PNG/BMP/JPEG detection, PDF/TXT/WAV and DOCX/ZIP detection.
- Image pixel/channel statistics, bit-plane export, LSB stream scanning, PNG chunk/CRC/truncation handling and metadata preservation/rejection of APNG/16-bit embedding.
- WAV RIFF chunk listing, LIST/INFO metadata, unknown chunks, PCM LSB, printable LSB stream scanning, frequency/spectral measurements, one- and 100-millisecond autocorrelation lag probes, windowed noise and phase indicators.
- TXT Unicode, whitespace, bidi, mixed-script and expanded confusable-character findings.
- PDF/DOCX metadata, hidden/tiny/white text, comments, attachments and attachment digests, JavaScript indicators, embedded objects, tracked changes, headers/footers and structural checks.
- Plain and encrypted round trips for all six payload carriers; 200 KB highly-compressible DOCX payload recovery in plain and encrypted modes.
- Argon2id, AES-256-GCM, HKDF key separation, version-1 encrypted-envelope compatibility, wrong-password/tamper rejection and scalar/vector position-permutation equivalence.
- Filename restrictions (including Windows device names, bidi/zero-width formatting controls and trailing spaces/dots), exclusive output creation, symlink refusal, terminal escape sanitisation and report overwrite protection.
- ZIP archive analysis, suspicious member names, CRC validation and detection of appended data.

## Manual carrier smoke checks

Using the shipped sample payload, analysis and both plain and password-protected round trips were manually exercised for PNG, BMP, WAV, TXT, PDF and DOCX. Each recovered payload had the same SHA-256 digest as the source payload.

The WAV demo carrier is five seconds of 8 kHz, mono, 16-bit PCM and includes RIFF `LIST/INFO` metadata plus an unknown test chunk. Its sample capacity is sufficient for the encrypted sample payload. The 2 MiB appended-data probes for PDF and DOCX and the 200 KB zero-filled DOCX regression are also automated tests.

A 1 MiB password-protected PNG benchmark completed in approximately 2.94 seconds for embedding and 0.71 seconds for extraction (3.65 seconds total) in this container. Timing varies by hardware and Python/cryptography build.

## CLI and packaging smoke checks

The following completed successfully in the validation environment:

```bash
python -m infosec_toolkit --help
python -m infosec_toolkit embed --help
python -m infosec_toolkit extract --help
python -m pip wheel --no-deps --no-build-isolation --wheel-dir dist .
```

A wheel was built and installed into a separate virtual environment. Its `infosec-toolkit --help` entry point and dynamic plugin discovery were checked using the compatible dependency set already available in the validation runtime. A fully isolated dependency download could not be performed because outbound package-index access was unavailable in that runtime. The interactive menu was smoke-tested with scripted input; it lists only the six payload-capable formats and exits normally, but it is still not covered by automated UI tests.

## External tools and environment boundaries

ExifTool is optional. The unit tests cover both installed/unavailable branches with mocked process responses; a live ExifTool invocation was not performed in this validation environment. The built-in signature scanner is a bounded triage aid and is not a full replacement for binwalk. Windows and Python 3.10–3.12 were not independently re-run after these changes; use the PowerShell setup steps in `README.md` and run the automated checks on the target Windows machine before submission.

Video processing and ZIP payload embedding/extraction are not implemented. ZIP is analysis-only; JPEG is also analysis-only. The six payload carriers are PNG, BMP, WAV, TXT, PDF and DOCX.
