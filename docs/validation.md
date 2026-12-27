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
- Live ExifTool 12.76 on `samples/carriers/sample.png`: completed.
- `demonstration.md` commands run, including plain and protected PNG and encrypted video round trips. The video input was generated from `sample.mkv`, because no `input-video.mp4` ships.

## Not verified

- **Windows:** not run for these changes. CI must run after they are pushed; check that both dangling-symlink tests pass rather than skip.
- **Microsoft Word** desktop and external **PDF viewer** checks.
