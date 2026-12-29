# Practice solutions (spoilers)

Run from the Infosec Toolkit project root in Ubuntu/WSL. Try each sample yourself first.

Password for 02 and 05: `Test@1234` (enter it when the toolkit prompts; it is not a command-line argument).

## Setup (run once)

```bash
mkdir -p manual/extraction manual/analysis manual/carriers
```

## 01_png_lsb.png

```bash
python -m infosec_toolkit extract samples/extraction/01_png_lsb.png -d manual/extraction/01 --carrier-dir manual/carriers
cat manual/extraction/01/*
```

## 02_png_encrypted.png

```bash
# Password when prompted: Test@1234
python -m infosec_toolkit extract samples/extraction/02_png_encrypted.png -d manual/extraction/02 --carrier-dir manual/carriers
cat manual/extraction/02/*
```

## 03_bmp_lsb.bmp

```bash
python -m infosec_toolkit extract samples/extraction/03_bmp_lsb.bmp -d manual/extraction/03 --carrier-dir manual/carriers
cat manual/extraction/03/*
```

## 04_audio_lsb.wav

```bash
python -m infosec_toolkit extract samples/extraction/04_audio_lsb.wav -d manual/extraction/04 --carrier-dir manual/carriers
cat manual/extraction/04/*
```

## 05_audio_encrypted.wav

```bash
# Password when prompted: Test@1234
python -m infosec_toolkit extract samples/extraction/05_audio_encrypted.wav -d manual/extraction/05 --carrier-dir manual/carriers
cat manual/extraction/05/*
```

## 06_pdf_attachment.pdf

```bash
python -m infosec_toolkit extract samples/extraction/06_pdf_attachment.pdf -d manual/extraction/06 --carrier-dir manual/carriers
cat manual/extraction/06/*
```

## 07_text_zerowidth.txt

```bash
python -m infosec_toolkit extract samples/extraction/07_text_zerowidth.txt -d manual/extraction/07 --carrier-dir manual/carriers
cat manual/extraction/07/*
```

## 08_docx_payload.docx

```bash
python -m infosec_toolkit extract samples/extraction/08_docx_payload.docx -d manual/extraction/08 --carrier-dir manual/carriers
cat manual/extraction/08/*
```

## 09_zip_payload.zip

```bash
python -m infosec_toolkit extract samples/extraction/09_zip_payload.zip -d manual/extraction/09 --carrier-dir manual/carriers
cat manual/extraction/09/*
```

## 10_video_payload.mkv

```bash
python -m infosec_toolkit extract samples/extraction/10_video_payload.mkv -d manual/extraction/10 --carrier-dir manual/carriers
cat manual/extraction/10/*
```

## 11_png_metadata.png

```bash
python -m infosec_toolkit analyze samples/analysis/11_png_metadata.png --no-exiftool --report manual/analysis/11.json
grep -oE 'FLAG\{[^}]*\}' manual/analysis/11.json | sort -u
```

## 12_jpeg_appended.jpg

```bash
python -m infosec_toolkit analyze samples/analysis/12_jpeg_appended.jpg --no-exiftool
```

## 13_png_raw_lsb.png

```bash
python -m infosec_toolkit analyze samples/analysis/13_png_raw_lsb.png --no-exiftool --report manual/analysis/13.json
grep -oE 'FLAG\{[^}]*\}' manual/analysis/13.json | sort -u
```

## 14_audio_metadata.wav

```bash
python -m infosec_toolkit analyze samples/analysis/14_audio_metadata.wav --no-exiftool --report manual/analysis/14.json
grep -oE 'FLAG\{[^}]*\}' manual/analysis/14.json | sort -u
```

## 15_audio_spectrogram.wav

```bash
python -m infosec_toolkit analyze samples/analysis/15_audio_spectrogram.wav --no-exiftool --spectrogram manual/analysis/15.png
xdg-open manual/analysis/15.png
```

## 16_pdf_whitetext.pdf

```bash
python -m infosec_toolkit analyze samples/analysis/16_pdf_whitetext.pdf --no-exiftool
python -c "from pypdf import PdfReader; print(PdfReader('samples/analysis/16_pdf_whitetext.pdf').pages[0].extract_text())"
```

## 17_text_trailing_whitespace.txt

```bash
python -m infosec_toolkit analyze samples/analysis/17_text_trailing_whitespace.txt --no-exiftool
python -c 'import re; from pathlib import Path; lines=Path("samples/analysis/17_text_trailing_whitespace.txt").read_text().splitlines(); bits="".join(m.group()[-8:].replace(" ","0").replace("\t","1") for line in lines if (m:=re.search(r"[ \t]{8,}$", line))); print("".join(chr(int(bits[i:i+8],2)) for i in range(0,len(bits)-7,8)))'
```

## 18_text_homoglyph.txt

```bash
python -m infosec_toolkit analyze samples/analysis/18_text_homoglyph.txt --no-exiftool
```

## 19_docx_hidden.docx

```bash
python -m infosec_toolkit analyze samples/analysis/19_docx_hidden.docx --no-exiftool
python -c "from docx import Document; print([p.text for p in Document('samples/analysis/19_docx_hidden.docx').paragraphs])"
```

## 20_zip_disguised.zip

```bash
python -m infosec_toolkit analyze samples/analysis/20_zip_disguised.zip --no-exiftool
```
