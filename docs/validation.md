# Validation record

## Latest cross-platform automated validation

Date: 30 December 2026

Commit: `331c76630897d0b76ec74f4f9d2734af4e2d9e50` — `docs: add final analysis report update`

GitHub Actions: [Run #9](https://github.com/26je0585/infosec-toolkit/actions/runs/52700350736)

| Check | Ubuntu / Python 3.12 | Windows / Python 3.12 |
|---|---:|---:|
| Dependency installation | Passed | Passed |
| Source and test compilation | Passed | Passed |
| Full pytest suite | Passed | Passed |
| CLI version check | Passed | Passed |
| Overall workflow | Success | Success |

Both platform jobs completed successfully. The workflow uploaded a separate JUnit test report for each platform; consult those artifacts for detailed per-test results.

## CLI extraction behaviour

- Extraction defaults to `outputs/extracted`.
- Carrier copies default to `outputs/carriers`.
- Recovered payloads and carrier copies are kept in separate directories.
- Existing files are not overwritten; numbered filenames are used for collisions.
- `--output-name` allows a custom recovered filename, subject to filename validation.
- `--require-encrypted` rejects unencrypted payloads.

## Analysis report behaviour

- Normal analysis prints a compact terminal report with file details, flag candidates and key findings.
- Explicit `FLAG{...}` candidates are indicators to verify, not proof by themselves.
- Appended-data findings can include a bounded printable preview and byte offset when the trailing data is safely readable.
- `--report path.json` saves the complete structured analysis while the compact summary remains visible in the terminal.
- `--text-report path.txt` saves a human-readable report.
- `--full-report` requests the detailed terminal report.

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

## Workflow configuration

The workflow runs on pushes, pull requests and manual dispatches. It tests Python 3.12 on Ubuntu and Windows, compiles the source and tests, runs the complete pytest suite, uploads a JUnit report for each platform, and verifies the CLI version. The workflow uses Node.js 24-compatible GitHub Actions releases and grants only `contents: read` permission.
