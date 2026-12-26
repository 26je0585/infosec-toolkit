# Audit remediation record

This document maps the final independent compliance audit findings to the current source changes and regression evidence. It is a traceability record, not a claim that every optional feature or external validation is complete.

## Blocking correctness and recovery findings

| Audit finding | Current implementation | Regression evidence |
|---|---|---|
| A valid ZIP appended to another carrier caused multiple plugins to claim it | ZIP and DOCX dispatch require the leading ZIP signature. For ZIP-based carriers, the EOCD whose local members begin at byte zero is selected as the primary package, even when a second ZIP is appended. PDF/TXT/DOCX/ZIP reports retain the outer format and surface the valid tail; TXT analysis uses only the leading text segment. | `test_valid_appended_zip_does_not_override_leading_carrier_plugin`; `test_cli_reports_valid_appended_zip_without_plugin_collision`; `test_docx_with_real_appended_zip_remains_docx_and_round_trips`; `test_txt_with_real_appended_zip_keeps_text_analysis_and_reports_tail`; `test_pdf_with_real_appended_zip_stays_pdf_and_reports_tail`; `test_zip_carrier_with_second_valid_zip_tail_analyses_leading_archive` |
| The previous tests used an invalid ZIP prefix rather than an actual ZIP | New regression fixture constructs a real archive with Python `zipfile` and appends the complete bytes to each carrier. | `tests/test_audit_regressions_final.py` valid-appended-ZIP tests |
| Large PDF attachments could exceed pypdf's default stream ceiling | PDF operations use pypdf's scoped configuration API with attachment/decoded-stream caps tied to the toolkit's 128 MiB payload bound. Raw and decoded embedded streams have the same explicit safety ceiling. | `test_pdf_reader_limits_allow_attachment_streams_above_75_million_bytes`; `test_pdf_pypdf_configuration_exposes_our_bounded_attachment_limit` |
| Windows failed to reject a dangling symlink as an occupied output path | `exclusive_binary_file` checks the link itself with `lstat()` before using `O_EXCL` for race-safe creation. | Existing `test_exclusive_output_rejects_dangling_symlink`; Linux local pass. Windows CI must rerun after applying this source tree. |
| Clean DOCX/ZIP files and random JPEG marker bytes produced false findings | Signature scanning suppresses each container's own structural marker and applies format-specific validation before reporting embedded candidates; JPEG requires plausible frame and scan headers. | `test_clean_docx_and_zip_do_not_report_their_own_zip_headers`; `test_random_jpeg_marker_bytes_are_not_reported_as_an_embedded_jpeg` |
| Steganographic images inside containers were not passed through image analysis | PDF attachment images, DOCX media/embedded image objects and ZIP images (including images found in inspected nested archives) are bounded, temporarily materialized under generated names and analyzed by `ImagePlugin`. | `test_pdf_attachment_image_is_analysed_for_toolkit_lsb_payload`; `test_docx_media_image_is_analysed_for_toolkit_lsb_payload`; `test_zip_image_member_is_analysed_for_toolkit_lsb_payload` |
| Nested ZIP limits were not reported | Nested ZIP/JAR analysis enforces depth, member-size and aggregate budgets and records skipped-depth/size/total-budget entries; the default report includes a coverage note. | `test_nested_archive_depth_limit_is_visible_in_default_report` |
| PDF annotations, tiny text and WAV phase/echo/noise findings were not visible in the compact report | Report formatter surfaces PDF annotation types/counts, tiny PDF operators, tiny DOCX runs, channel autocorrelation peaks, phase/reversal candidates and noise-floor windows. | `test_report_surfaces_pdf_annotations_and_tiny_docx_text`; `test_report_reads_audio_autocorrelation_from_channel_root` |

## Cryptographic placement

New password-protected PNG/BMP carriers use envelope version 4. The AES-CTR deterministic CSPRNG and unbiased partial Fisher-Yates sampling select unique individual channel positions rather than groups of eight. A locator remains sequential to let extraction discover the envelope; documentation explicitly states that protected-payload existence is detectable. Versions 1, 2 and 3 retain their original extraction/placement paths.

Regression evidence:

- `test_image_v4_uses_individual_channel_positions_and_round_trips`
- `test_previous_image_transport_versions_remain_extractable` for v1/v2/v3
- Existing v1/v2/v3 envelope and video compatibility tests

## Additional user-visible remediation

- TXT payload expansion is preflighted before allocating the zero-width bit string.
- PDF/DOCX dispatch follows detected content rather than an untrusted suffix.
- WAV analysis uses bounded windows over the full recording; memory remains bounded without truncating the analysis to the first sample.
- GIF/TIFF/WebP have read-only content detection and first-frame pixel/LSB inspection.
- Archive members have bounded full-content embedded-signature scanning; image members are analyzed separately.
- Default reports surface coverage/limits and prioritize actionable REVIEW items over informational notes.
- CI stores JUnit output artifacts so platform-specific test failures can be diagnosed.

## Items deliberately not marked complete

- **Git history:** the current tree no longer tracks the local virtual-environment export, but older commits still contain it. The PowerShell cleanup script changes only the current index/tree. A history rewrite and force-push is a separate destructive operation that requires explicit approval and coordination.
- **Windows CI:** the prior Windows failure was identified precisely and the source fix is in place, but the GitHub Actions matrix must rerun against the updated commit before cross-platform CI can be marked complete.
- **pypdf API:** the current offline local environment has pypdf 5.9.0, so the scoped-configuration API test is skipped locally. The package requires pypdf 7.4.2 or newer; CI should execute the test against that declared version.
- **Microsoft Word desktop:** manual open/save verification remains external.
- **ExifTool:** the previous independent audit reported a successful live ExifTool 12.76 check; that check was not repeated in this workspace.
- **Pillow CVE-2026-137940:** see `docs/dependency-security.md`. The toolkit does not call `PIL.ImageMath`; no fixed Pillow release was available in the last checked upstream status, so no unreleased version is pinned.
- **Video:** frame analysis remains sampled; audio-stream analysis remains bounded to the first 30 seconds.
- **GIF/TIFF/WebP:** read-only and first-frame pixel/LSB metrics for multi-frame files; no payload embedding or complete format-specific structure parser is claimed.
- **Containers:** analysis uses explicit size, count, depth and byte budgets. It reports skipped work and is not an exhaustive recursive forensic parser for every embedded document/media format.

## Latest local validation

The current source tree compiles and has **284 passed, 1 skipped, 0 failed**. The skipped test checks pypdf's scoped configuration API unavailable in the installed local pypdf 5.9.0; the project requires pypdf 7.4.2 or newer. See `docs/validation.md` for the full environment, commands, Windows CI status and remaining external checks.
