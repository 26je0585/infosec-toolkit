# Demonstration guide

Activate the virtual environment and install the project first.

## Analyse a sample

```bash
python -m infosec_toolkit analyze samples/carriers/sample.png --report reports/image.json --text-report reports/image.txt
python -m infosec_toolkit analyze samples/carriers/sample.wav --report reports/audio.json
python -m infosec_toolkit analyze samples/carriers/sample.pdf --report reports/pdf.json
python -m infosec_toolkit analyze samples/carriers/sample.docx --report reports/docx.json
python -m infosec_toolkit analyze samples/carriers/sample.txt --report reports/text.json
```

## Embed without a password

```bash
python -m infosec_toolkit embed samples/carriers/sample.png samples/payloads/secret_message.txt --output outputs/plain.png
```

## Embed with a password

```bash
python -m infosec_toolkit embed samples/carriers/sample.png samples/payloads/secret_message.txt --output outputs/protected.png --encrypt
```

The terminal requests the password twice without displaying it.

## Extract

```bash
python -m infosec_toolkit extract outputs/protected.png --output-dir outputs/recovered
```

The terminal requests the password. The recovered file is written with its original filename and can be opened normally.

## Regression tests

```bash
python -m compileall -q infosec_toolkit tests
python -m pytest -q
```
