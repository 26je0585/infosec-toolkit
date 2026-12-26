# Audit remediation record

This file maps the external compliance audit findings to source changes and regression evidence in this source tree. It is a traceability aid, not a claim that every optional capability or external validation is complete. The independent reviewer should rerun the tests and inspect each listed implementation.

## High-priority correctness and recovery findings

| Audit finding | Current implementation | Regression evidence |
|---|---|---|
| Interleaved image LSB findings were dropped by the compact report | `core/reporting.py` recursively aggregates nested dictionaries/lists/tuples and reports toolkit markers | `test_interleaved_image_toolkit_marker_reaches_compact_report` |
| Appended PNG/WAV data was not visible in the report | `core/reporting.py` surfaces structural appended-data findings and embedded signature indicators | `test_appended_png_zip_tail_reaches_compact_report`; `test_appended_wav_zip_tail_reaches_compact_report` |
| Large TXT payloads expanded in memory before the safety rejection | `core/text_payload.py` calculates encoded output size before decoding/encoding the carrier or constructing the zero-width string | `test_text_payload_rejects_oversized_zero_width_expansion_before_reading` |
| PDF extraction used a smaller stream cap than embedding | `core/document_payload.py` applies a shared bounded extraction limit up to the configured document payload limit | `test_pdf_attachment_stream_above_previous_32_mib_limit`; `test_pdf_payload_round_trip_above_32_mib` |
| Renamed PDF/DOCX carriers were rejected despite valid content | `core/document_payload.py` dispatches from detected file content rather than the filename suffix | `test_renamed_pdf_carrier_uses_detected_content_for_embed_and_extract`; DOCX counterpart |
| Position selection did not literally use a CSPRNG | Version 3 uses an AES-CTR deterministic CSPRNG with unbiased rejection sampling and unique block selection; v1/v2 schedules remain readable | CSPRNG deterministic/uniqueness/key-separation tests and v2 compatibility regression |

## Other correctness, reporting and hardening findings

| Audit area | Current implementation | Evidence / limit |
|---|---|---|
| PDF executable attachments and DOCX embedded objects were not surfaced | Document plugin detects selected embedded-file signatures and default report shows executable indicators, toolkit markers and object/member names | PDF MZ attachment and DOCX embedded-object regression tests; bounded signature triage is not a full malware scanner |
| WAV analysis stopped after the first short sample | WAV analysis streams the complete supported PCM file in bounded windows, including LSB carry across window boundaries | Later-window marker regression; maximum file and channel limits remain enforced |
| Image LSB statistical screening | Even/odd pair chi-square screening added with explanatory caveats | Chi-square regression; statistical indicators can have false positives |
| False-positive printable strings | Minimum length and alphanumeric-ratio filtering added | Existing audio/image scanner tests; heuristic false positives remain possible |
| Non-24-bit BMP output could silently alter carrier modes | Payload embedding now rejects unsupported palette/grayscale/32-bit BMP modes rather than silently dropping alpha or changing the carrier | BMP rejection and preservation tests |
| Password entry in non-interactive terminals | Password prompt requires an interactive TTY and returns a clear error otherwise | CLI prompt regression |
| External plugin extensibility/report output | Entry-point discovery and plugin-provided report summaries/findings are supported | External entry-point plugin regression; installed plugin code is trusted Python and executes on import |
| CLI and user-facing report polish | `--version`, menu video verification, optional detailed view, bounded progress display, coverage and overall assessment added | CLI/version/menu/report regression tests |
| Runtime/test dependency separation and CI | pytest moved to development extras; Ubuntu and Windows Python 3.12 workflow added | GitHub Actions result is pending until the updated branch is pushed and workflow runs |
| Additional image formats | GIF/TIFF/WebP now receive content-based detection and read-only pixel/metadata analysis | Parameterized tests; multi-frame pixel/LSB analysis covers first frame only; deep container parsing and payload embedding are not provided |

## Items deliberately not marked complete

- The repository history still contains a previously committed local virtual-environment export. The cleanup script removes the known folder from the current Git index, but **does not erase old commits**. A history rewrite and force-push requires separate approval and coordination.
- ExifTool was not available for a live integration run in this workspace. Mock/absence behavior is tested; a real ExifTool run remains external verification.
- Microsoft Word desktop is not available here. DOCX should be opened/saved in Word on Windows before claiming desktop compatibility.
- Windows CI has been configured but is not verified until GitHub Actions runs on the new commit.
- Video frame inspection remains sampled, and video audio analysis is limited to the first 30 seconds. This is documented as a stretch-goal limitation.
- GIF/TIFF/WebP support is read-only and first-frame based for multi-frame pixel/LSB metrics. Full format-specific chunk/IFD analysis is not claimed.
- ZIP member signature checks inspect bounded leading bytes. They identify selected file signatures but do not recursively perform full forensic analysis of every embedded member type.
- Detection and statistical indicators are heuristic. A clean report is not proof that a file contains no concealed data.

## Verification command

Run from the project root using a clean Python 3.12 or newer environment:

```bash
python -m compileall -q infosec_toolkit tests
python -m pytest -q
python -m infosec_toolkit --version
```

The local source-tree run recorded in `docs/validation.md` is **263 passed, 0 failed**. The reviewer should independently verify the actual checked-out commit, runtime dependency versions, and platform-specific results.
