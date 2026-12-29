# Validation record

## Latest cross-platform automated validation

Date: 29 December 2026

Commit: `b64be12` — `feat: finalise extraction workflow and sample organisation`

GitHub Actions: [Run #7](https://github.com/26je0585/infosec-toolkit/actions/runs/52589449558)

| Check | Ubuntu / Python 3.12 | Windows / Python 3.12 |
|---|---:|---:|
| Source and test compilation | Passed | Passed |
| Full pytest suite | 341 passed | 341 passed |
| CLI version check | Passed | Passed |
| Overall workflow | Success | Success |

Test execution times:
- Ubuntu: 33.28 seconds.
- Windows: 35.32 seconds.

Both operating systems completed the full automated test suite successfully.

## CLI extraction behaviour

- Extraction defaults to `outputs/extracted`.
- Carrier copies default to `outputs/carriers`.
- Recovered payloads and carrier copies are kept in separate directories.
- Existing files are not overwritten; numbered filenames are used for collisions.
- `--output-name` allows a custom recovered filename, subject to filename validation.
- `--require-encrypted` rejects unencrypted payloads.

## Sample organisation

- `samples/extraction/`: practice exercises 01–10.
- `samples/analysis/`: forensic exercises 11–20.
- `samples/embedding/carriers/`: original embedding carriers.
- `samples/embedding/payloads/`: original embedding payloads.
- `docs/practice/`: practice solutions and answer key.

The repository does not ship a separate clean-reference sample folder.

## External application checks — not yet verified

These checks are not covered by the automated pytest suite:

- Microsoft Word desktop: opening and rendering the supplied DOCX sample.
- An external PDF viewer: opening and rendering the supplied PDF samples.

Do not treat these external application checks as passed until they have been performed manually.

## Workflow maintenance

The GitHub Actions workflow is being updated to Node.js 24-compatible action releases.

After that workflow update is committed, run the automated checks again and confirm both operating-system jobs pass.
