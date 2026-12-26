# Demonstration guide

The examples below use the repository's sample carriers and the 98-byte payload in `samples/payloads/secret_message.txt`. Existing output files are never overwritten, so choose fresh output names or remove only the generated files from your previous demonstration.

## Install

**Windows PowerShell**

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

**Linux / WSL**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## Analyse sample files

```bash
python -m infosec_toolkit analyze samples/carriers/sample.png --report reports/image.json --text-report reports/image.txt
python -m infosec_toolkit analyze samples/carriers/sample.bmp --no-exiftool
python -m infosec_toolkit analyze samples/carriers/sample.wav --report reports/audio.json
python -m infosec_toolkit analyze samples/carriers/sample.pdf --report reports/pdf.json
python -m infosec_toolkit analyze samples/carriers/sample.docx --report reports/docx.json
python -m infosec_toolkit analyze samples/carriers/sample.txt --report reports/text.json
```

The WAV sample is a five-second, 8 kHz, mono, 16-bit PCM carrier. It has substantially more capacity than the previous short sample and is suitable for the small encrypted demonstration payload.

Export the 24 RGB bit-plane images from a PNG/BMP carrier:

```bash
python -m infosec_toolkit analyze samples/carriers/sample.png --bit-planes outputs/bit-planes --no-exiftool
```

Export an audio spectrogram:

```bash
python -m infosec_toolkit analyze samples/carriers/sample.wav --spectrogram outputs/sample-spectrogram.png --no-exiftool
```

JPEG and ZIP are analysis-only. For example, pass a JPEG or ZIP file to `analyze`; payload embedding/extraction for those formats is not implemented.

## Embed without a password

```bash
python -m infosec_toolkit embed samples/carriers/sample.png samples/payloads/secret_message.txt --output outputs/plain.png
```

The CLI prints a SHA-256 digest of the original payload. Expected terminal cues include `Embedding successful!`, the selected carrier plugin, and `Payload SHA-256: <64 hexadecimal characters>`.

## Embed with a password

```bash
python -m infosec_toolkit embed samples/carriers/sample.wav samples/payloads/secret_message.txt --output outputs/protected.wav --encrypt
```

The terminal requests the password twice without displaying it. The WAV sample has enough capacity for the encrypted example. A password-protected PNG is also suitable for demonstration.

## Extract and verify

```bash
python -m infosec_toolkit extract outputs/protected.wav --output-dir outputs/recovered
```

The terminal requests the password, restores the original filename and prints the recovered file's SHA-256 digest. Expected terminal cues include `Extraction successful!` and `Recovered SHA-256: <64 hexadecimal characters>`. Compare this digest with the one printed during embedding; matching hashes prove the recovered bytes match the source payload.

The toolkit refuses to overwrite an existing recovered file or report. Use a new output directory/name for repeat runs.

## Regression tests

```bash
python -m compileall -q infosec_toolkit tests
python -m pytest -q
```
