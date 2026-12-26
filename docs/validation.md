# Validation record

This is a record of the checks run against the prepared source bundle. Re-run the commands below after making local changes.

## Automated checks

```bash
python -m compileall -q infosec_toolkit tests
python -m pytest -q
```

Result for this prepared bundle: **147 tests passed**.

Coverage includes:

- Dynamic plugin discovery and content-based plugin detection.
- A sample third-party plugin proving core payload dispatch does not need a new format branch.
- Image properties, all 256 histogram bins, all eight bit planes, LSB statistics, PNG structure and colour statistics.
- WAV PCM, LSB, spectral and channel relationship measurements.
- TXT Unicode, whitespace, bidi, mixed-script and confusable-character findings.
- PDF/DOCX metadata, text, comments, attachments, objects and structural checks.
- Unencrypted and password-protected round trips for all six carrier formats.
- Wrong-password rejection, modified ciphertext rejection and legacy payload compatibility.
- Human-readable and JSON report generation.

## CLI smoke checks

The unified CLI was exercised against sample carriers in PNG, BMP, WAV, TXT, PDF and DOCX. Each unencrypted carrier was embedded, extracted and compared byte-for-byte with the original sample payload.

The analysis CLI was also exercised for all six sample carriers, creating both JSON and readable text reports.

## Packaging

The editable package installation and `infosec-toolkit --help` entry point were checked using locally available build tools. A normal installation can use:

```bash
python -m pip install -e .
```

## External tools and scope boundaries

ExifTool is optional and was not required for the tests. Its report states when it is unavailable. The built-in signature scanner is a bounded triage aid and can produce false positives; it is not a full replacement for binwalk. Video and generic archive/container processing remain stretch goals outside this core release.
