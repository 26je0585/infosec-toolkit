# Validation record

## Linux, 27 December 2026

Base commit `d5201de` plus the re-audit changes and the final completion fixes.

```bash
python -m compileall -q infosec_toolkit tests
python -m pytest -q
python -m infosec_toolkit --version
```

- `compileall`: passed.
- pytest on Python 3.12.3 and on Python 3.13: 335 passed, 0 failed, 0 skipped.
- Version: `infosec-toolkit 1.0.0`.
- Live ExifTool 12.76 on `samples/embedding/carriers/sample.png`: completed.
- `demonstration.md` commands run, including plain and protected PNG and encrypted video round trips. The video input was generated from `sample.mkv`, because no `input-video.mp4` ships.

## Latest cross-platform CI run for sample/extraction reorganisation

Commit `0834093` (`feat: reorganize samples and improve extraction workflow`), GitHub Actions run [#5](https://github.com/26je0585/infosec-toolkit/actions/runs/52586516209):

- Ubuntu / Python 3.12: **341 passed**.
- Windows / Python 3.12: **340 passed, 1 failed**. The failure was limited to a CLI test comparing POSIX `/` path strings against Windows `\` output; the extraction itself and both output files were correct.
- This update normalises path separators in that test. Re-run both CI jobs after committing this correction before treating cross-platform validation as complete.

## Not verified

- **Microsoft Word** desktop and external **PDF viewer** checks.


## CLI usability follow-up

- Analysis report files (`--report` and/or `--text-report`) suppress the terminal report body by default. `--full-report` explicitly enables terminal report output when needed.
- Extraction defaults to `outputs/extracted`. `--output-name` selects a safe simple filename. Repeated extraction with the embedded filename uses a numbered suffix instead of overwriting an existing file.
- Sample challenges are organised under `samples/extraction/` (01–10), `samples/analysis/` (11–20), and `samples/embedding/` (original carriers and payloads).
- The repository keeps the three requested sample categories and does not ship a separate clean-reference folder.
- The CLI usability follow-up must be validated by running the local test suite and both platform CI jobs after applying this update.

- Successful CLI extraction saves the recovered payload and a byte-for-byte copy of the source carrier in separate directories (`outputs/extracted/` and `outputs/carriers/` by default). Both use no-overwrite, numbered-name collision handling. The CLI copies one carrier file only; it does not merge directory trees. The CLI rejects equal or nested carrier/recovered output directories.
