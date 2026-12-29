# Demonstration guide

Run commands from the repository root in Ubuntu/WSL after activating the project virtual environment and installing requirements. The same `python -m infosec_toolkit` commands work in Windows PowerShell when the project environment is active.

## 1. Show the interactive application

```bash
python -m infosec_toolkit
```

Choose `4` to show analysis formats and payload carriers. Choose `5` for video re-encoding verification or `6` to exit. The analysis flow can save JSON and text reports.

## 2. Analyse a photo with a compact terminal report

```bash
python -m infosec_toolkit analyze samples/embedding/carriers/sample.png --no-exiftool
```

When no report file is requested, the compact findings appear in the terminal. Save a report to avoid printing the complete report body twice:

```bash
python -m infosec_toolkit analyze samples/embedding/carriers/sample.png --no-exiftool --report outputs/sample-image.json --text-report outputs/sample-image.txt
```

Only the file identity/plugin summary and report-save confirmations appear in the terminal. Add `--full-report` when you explicitly want the detailed report printed as well.

Optional bit-plane and LSB visualisations:

```bash
python -m infosec_toolkit analyze samples/embedding/carriers/sample.png --bit-planes outputs/png-bit-planes
python -m infosec_toolkit analyze samples/embedding/carriers/sample.png --lsb-views outputs/png-lsb-views
```

## 3. Analyse audio and export a spectrogram

```bash
python -m infosec_toolkit analyze samples/embedding/carriers/sample.wav --no-exiftool --spectrogram outputs/sample-spectrum.png
```

The audio plugin analyses the complete recording in bounded windows. The spectrogram is saved at the requested path.

## 4. Analyse a document or ZIP archive

```bash
python -m infosec_toolkit analyze samples/embedding/carriers/sample.pdf --no-exiftool --report outputs/sample-pdf.json
python -m infosec_toolkit analyze samples/embedding/carriers/sample.docx --no-exiftool
python -m infosec_toolkit analyze samples/embedding/carriers/sample.zip --no-exiftool
```

The JSON report contains the complete structured findings. An indicator is a lead for review, not proof of tampering or concealment.

## 5. Analyse and browse video frames

```bash
python -m infosec_toolkit analyze samples/embedding/carriers/sample.mkv --no-exiftool --video-frames outputs/video-frames
```

The terminal shows a compact video summary and the tool writes up to 12 evenly spaced PNG previews into the selected directory. The video plugin requires the `imageio-ffmpeg` dependency installed from `requirements.txt`.

## 6. Embed, extract and verify a payload

Plain PNG example:

```bash
python -m infosec_toolkit embed samples/embedding/carriers/sample.png samples/embedding/payloads/secret_message.txt --output outputs/sample-embedded.png
python -m infosec_toolkit extract outputs/sample-embedded.png --output-dir outputs/extracted/plain --carrier-dir outputs/carriers
```

Password-protected PNG example:

```bash
python -m infosec_toolkit embed samples/embedding/carriers/sample.png samples/embedding/payloads/secret_message.txt --output outputs/sample-protected.png --encrypt
python -m infosec_toolkit extract outputs/sample-protected.png --output-dir outputs/extracted/protected --carrier-dir outputs/carriers --require-encrypted
```

Extraction preserves the embedded filename by default. It saves the recovered payload under `outputs/extracted/` (or the chosen `--output-dir`) and a separate copy of the input carrier under `outputs/carriers/` (or the chosen `--carrier-dir`). These must be separate, non-overlapping directories; only one carrier file is copied, and source files are not moved. Repeated file names receive a numbered suffix instead of being overwritten. To choose a different recovered filename, add `--output-name recovered-copy.txt`. If a recovered filename or carrier copy name already exists, the toolkit uses a numbered name such as `secret_message (2).txt` or `sample (2).png`; it never overwrites existing files or merges directory trees.

The terminal reports SHA-256 values for the payload and recovered file so you can compare them.

## 7. Video round trip and re-encoding check

```bash
python -m infosec_toolkit embed input-video.mp4 samples/embedding/payloads/secret_message.txt --output outputs/video-embedded.mkv --encrypt
python -m infosec_toolkit extract outputs/video-embedded.mkv --output-dir outputs/extracted/video --carrier-dir outputs/carriers --require-encrypted
```

To test a video after a separate re-encode:

```bash
python -m infosec_toolkit verify-video outputs/video-embedded.mkv outputs/video-reencoded.mkv --report outputs/video-reencode-check.json
```

The comparison checks only the supplied pair. Lossy encoding may destroy LSB payloads.

## 8. Run validation

```bash
python -m compileall -q infosec_toolkit tests
python -m pytest -q
```

The test suite result and platform limitations are recorded in `docs/validation.md`.

## 9. Practice challenges

- Extraction challenges 01–10: `samples/extraction/`.
- Forensic-analysis challenges 11–20: `samples/analysis/`.
- Clean embedding carriers and payloads: `samples/embedding/carriers/` and `samples/embedding/payloads/`.
- Practice commands: `docs/practice/SOLUTIONS.md`.
- Spoiler answer key: `docs/practice/ANSWER-KEY.txt`.
