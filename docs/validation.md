# Validation record

This document records checks performed on the current audit-remediation source tree. It distinguishes local evidence from platform and desktop-tool checks that require a separate environment.

## Automated validation in this workspace

Environment: Linux container, Python 3.13.5, Pillow 12.3.0, NumPy 2.3.5, pypdf 5.9.0, python-docx 1.2.0, cryptography 46.0.4, Rich 15.0.0, imageio-ffmpeg 0.6.0 and pytest 9.0.2.

Commands:

```bash
python -m compileall -q infosec_toolkit tests
python -m pytest -q --durations=20
python -m infosec_toolkit --version
```

Latest complete source-tree validation: **284 passed, 1 skipped, 0 failed** across four non-overlapping test batches covering every test module. The batch results were 59 passed; 97 passed / 1 skipped; 87 passed; and 41 passed. The one skip is the test for pypdf's scoped configuration API because this offline workspace currently has pypdf 5.9.0. The project metadata requires `pypdf>=7.4.2`; CI installs the declared dependency and should execute that test rather than skip it. `compileall` passed, and the version command returned `infosec-toolkit 1.0.0`.

Regression coverage added for the final audit includes:

- Genuine ZIP archives appended to PNG, BMP, WAV, JPEG, MKV, PDF, TXT, DOCX and ZIP files: plugin selection remains based on the leading carrier/package; the tail is reported rather than selected as a competing plugin. TXT analysis is restricted to the valid leading text segment, and DOCX parsing uses the leading DOCX ZIP package even when a second ZIP follows. The CLI and real-file paths are exercised, not only helper functions.
- Deeply nested ZIP fixtures stop at the configured depth and the default report explicitly states that inspection was skipped at that boundary.
- Clean ZIP and DOCX containers do not flag their own ZIP headers; random JPEG marker bytes do not become an embedded JPEG finding without a plausible JPEG frame/scan structure. For a ZIP-based carrier with another ZIP appended, the EOCD matching local member headers at offset zero is selected as the primary package and the second archive is reported as tail data.
- A 76,000,000-byte deterministic high-entropy PDF attachment round trip. This is deliberately not repetitive test data, so its compressed stream remains above the historical 75,000,000-byte pypdf threshold. The recovered SHA-256 is compared with the source.
- PDF scoped stream/decompression limits remain bounded to the toolkit's document limit and are applied only while processing PDFs.
- A dangling-symlink output path is rejected by `exclusive_binary_file` after an `lstat` preflight, while `O_EXCL` remains the atomic creation guard.
- Toolkit LSB markers inside image members of ZIPs, nested ZIPs, DOCX media/embeddings and PDF attachments are run through the ordinary image analyzer under explicit size/count/aggregate budgets.
- Nested archive depth, member-size and aggregate-byte limits are surfaced as skipped-analysis information.
- PDF annotations, tiny PDF/DOCX text, WAV phase/noise/autocorrelation indicators and document metadata/Unicode/whitespace findings are surfaced by the default compact report.
- Version-4 encrypted PNG/BMP placement selects unique individual channel positions with the deterministic AES-CTR CSPRNG; regression tests preserve version-1, version-2 and version-3 extraction compatibility.
- Existing core, plugin, audio, video, archive, document, payload, CLI and safe-I/O tests remain in the full suite.

The high-entropy 76 MB PDF regression passed locally under pypdf 5.9.0. The pypdf 7.4.2 scoped-configuration branch is not runtime-verified in this offline container; the API test is designed to run in CI after dependency installation.

## GitHub Actions and platform checks

The previous audited commit `50124516b8f205a3d94050664f33d185126ba182` passed Ubuntu CI and failed Windows CI in `test_exclusive_output_rejects_dangling_symlink`. The recovered Windows log showed that the dangling symlink was created successfully but the exclusive-write helper did not raise `FileExistsError`.

The current source now performs `Path.lstat()` before `os.open(O_CREAT | O_EXCL)`, so dangling links are treated as occupied names on Windows as well as POSIX. The existing regression test passes in this Linux workspace. **Windows Actions has not yet been rerun against these uncommitted source changes**; the fix must be pushed and the Windows matrix job must pass before claiming cross-platform CI completion. The workflow now saves a JUnit test report as an artifact to make future failures diagnosable.

## External tools and manual checks

- Claude's prior audit of commit `5012451` reported that live ExifTool 12.76 worked and returned metadata/author fields. It has not been rerun against this source tree.
- Microsoft Word desktop is not available in this workspace. DOCX should be opened and saved in Word on Windows before claiming desktop compatibility.
- The current source package was not tested on a physical Windows workstation. GitHub Actions is the required next platform check.

## Known limits that are disclosed rather than hidden

- PDF text extraction is not OCR; image-only pages may contain no extractable text.
- PNG/BMP LSB scanning and statistical tests are heuristic. They cannot prove absence of concealed data and may generate leads requiring human review.
- WAV analysis processes the complete supported recording in bounded windows. Video frame analysis remains sampled and video audio analysis remains limited to the configured first 30-second segment.
- GIF, TIFF and WebP are read-only analysis formats. Multi-frame pixel/channel/LSB metrics currently describe the first frame; deeper format-specific parsing and payload embedding are not claimed.
- ZIP/DOCX/PDF container inspection is budgeted. ZIP members receive bounded full-content signature scanning when eligible, while image members are passed through the image analyzer; oversized, encrypted or over-budget items are reported as skipped. This is not full recursive analysis of every arbitrary embedded document/media type.
- Video payload embedding emits lossless FFV1 `.mkv`; lossy re-encoding can alter frame LSBs and destroy payloads.
- Text zero-width steganography is detectable by Unicode-aware inspection.
- Unencrypted legacy packages use CRC32 for accidental-corruption detection, not cryptographic authentication. Password-protected packages use authenticated encryption.
- Version-4 image envelopes use an explicit locator so extraction can find the encrypted data. The locator makes the presence of a protected payload detectable; it does not promise steganographic invisibility of the existence of encryption.
- The previous repository history still contains a committed local virtual-environment export. The cleanup script only removes it from the current index/tree. Purging historical objects requires a coordinated history rewrite and force-push, which is deliberately not performed without explicit approval.
