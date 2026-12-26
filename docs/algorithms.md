# Algorithms and implementation notes

## Image carriers (PNG/BMP)

The toolkit stores package bits in the least-significant bit of RGB channel values. The analysis plugin reports per-channel statistics, all 256 histogram bins, entropy, unique values, parity, eight bit planes, RGB colour counts, sampled inter-channel correlations, PNG chunk CRCs or BMP header geometry, and estimated theoretical capacity.

When password protection is enabled, the original versioned payload package is encrypted. The outer encrypted package's small bootstrap region is read sequentially; the encrypted body uses an HMAC-derived Feistel permutation based on an Argon2id key. The alpha channel is excluded. The output remains PNG/BMP and must not be re-encoded through a lossy format.

## WAV carriers

Embedding uses one LSB per integer PCM sample. The processor supports 8-, 16-, 24- and 32-bit integer PCM. IEEE floating-point and extensible WAV are not supported. Analysis includes sample-level statistics, LSB distribution, FFT-derived frequency measurements, broad spectral bands, spectral flatness, autocorrelation indicators and multichannel correlation/delay estimates. These are indicators, not proof of concealed data.

## TXT carriers

Payload bits and the package filename are represented with zero-width Unicode markers. UTF-8 and BOM-marked UTF-16 are supported. The method is detectable through Unicode inspection and the text processor has a 2 MiB payload limit.

## PDF and DOCX carriers

PDF payloads are stored as an embedded-file attachment. DOCX payloads are stored as an additional ZIP package member. These are package/attachment methods, not pixel/sample LSB methods; forensic inspection can identify their presence.

## Payload package and integrity

The legacy package stores a magic identifier, version, UTF-8 filename, payload length and CRC32 checksum. CRC32 detects accidental corruption but is not a cryptographic authenticator.

## Password protection

- Argon2id derives a 256-bit encryption key using a fresh 16-byte salt.
- AES-256-GCM encrypts and authenticates the package with a fresh 12-byte nonce.
- KDF parameters, version, salt and nonce are stored in the encrypted envelope.
- The AES-GCM authentication tag rejects incorrect passwords and modified ciphertext.
- The password is not stored in the carrier and is requested through a hidden terminal prompt.

Encryption protects content; it does not make the existence of embedded data undetectable.

## Analysis interpretation

Statistics such as LSB balance, spectral flatness, autocorrelation peaks, unusual Unicode and appended bytes are screening indicators. Ordinary files can produce unusual results. A finding should be reviewed in its file-format and usage context; a statistical flag alone is not a forensic conclusion.


## Header and embedded-signature screening

The header analyzer checks format-aware end markers and declared container sizes. A bounded signature scanner also searches for common embedded file signatures (such as PDF, ZIP, PNG, JPEG, GZIP, 7-Zip, RAR and ELF) and reports offsets. This is a lightweight triage feature; it can produce false positives and is not a full replacement for binwalk or format-specific parsers.
