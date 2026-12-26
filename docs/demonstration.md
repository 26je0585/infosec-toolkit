# Demonstration guide

This guide uses the shipped sample carriers and payload. Run commands from the repository root after installing requirements. In Windows PowerShell, use `python` after activating `.venv`, or replace it with `\.venv\Scripts\python.exe`.

## 1. Show the interactive application

```powershell
python -m infosec_toolkit
```

Choose `4` to show the distinct analysis formats and payload carriers. Choose `5` for video re-encoding verification or `6` to exit. The analysis flow also asks whether to print the detailed technical report.

## 2. Analyse a photo with a compact report

```powershell
python -m infosec_toolkit analyze samples/carriers/sample.png --no-exiftool
```

The terminal shows file identity, dimensions, mode, transparency, estimated capacity and review points. It does not print raw histograms or channel arrays.

Optional bit-plane and LSB visualisations:

```powershell
python -m infosec_toolkit analyze samples/carriers/sample.png --bit-planes outputs/png-bit-planes
python -m infosec_toolkit analyze samples/carriers/sample.png --lsb-views outputs/png-lsb-views
```

## 3. Analyse audio and export a spectrogram

```powershell
python -m infosec_toolkit analyze samples/carriers/sample.wav --no-exiftool --spectrogram outputs/sample-spectrum.png
```

The report shows complete recording metadata and confirms that signal analysis ran across the complete recording in bounded windows; the window size and count are displayed.

## 4. Analyse a document or ZIP archive

```powershell
python -m infosec_toolkit analyze samples/carriers/sample.pdf --no-exiftool --report outputs/sample-pdf.json
python -m infosec_toolkit analyze samples/carriers/sample.docx --no-exiftool
python -m infosec_toolkit analyze samples/carriers/sample.zip --no-exiftool
```

The JSON report contains the complete structured findings. Do not interpret a heuristic indicator as proof without reviewing the source context.

## 5. Analyse and browse video frames

The repository includes a short sample MKV with a video and audio stream:

```powershell
python -m infosec_toolkit analyze samples/carriers/sample.mkv --no-exiftool --video-frames outputs/video-frames
```

The same command accepts supported MP4/MOV/MKV/WebM/AVI source files.

The terminal shows resolution, frame rate, duration, codec, sampled-frame count and any review points. Up to 12 evenly spaced PNG previews are written to the selected directory.

## 6. Embed, extract and verify a payload

Plain PNG example:

```powershell
python -m infosec_toolkit embed samples/carriers/sample.png samples/payloads/secret_message.txt --output outputs/sample-embedded.png
python -m infosec_toolkit extract outputs/sample-embedded.png --output-dir outputs/recovered-plain
```

Protected PNG example:

```powershell
python -m infosec_toolkit embed samples/carriers/sample.png samples/payloads/secret_message.txt --output outputs/sample-protected.png --encrypt
python -m infosec_toolkit extract outputs/sample-protected.png --output-dir outputs/recovered-protected --require-encrypted
```

The terminal reports SHA-256 for the input and recovered file so the hashes can be compared. Existing output files are not overwritten.

## 7. Video round trip and re-encoding check

```powershell
python -m infosec_toolkit embed input-video.mp4 samples/payloads/secret_message.txt --output outputs/video-embedded.mkv --encrypt
python -m infosec_toolkit extract outputs/video-embedded.mkv --output-dir outputs/video-recovered --require-encrypted
```

To test a video after a separate re-encode:

```powershell
python -m infosec_toolkit verify-video outputs/video-embedded.mkv outputs/video-reencoded.mkv --report outputs/video-reencode-check.json
```

The re-encode check compares hashes from the supplied pair. Lossy encoding may destroy LSB data; failure is an expected outcome of this experiment.

## 8. Run validation

```powershell
python -m compileall -q infosec_toolkit tests
python -m pytest -q
```

The authoritative current result and environment limitations are recorded in `docs/validation.md`.
