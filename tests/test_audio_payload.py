from __future__ import annotations

import struct

import pytest

from infosec_toolkit.core.audio_payload import AudioPayloadProcessor


def make_wav(
    path,
    bits=16,
    sample_count=4000,
    channels=1,
    format_tag=1,
):
    width = bits // 8
    block_align = channels * width
    sample_rate = 8000

    fmt = struct.pack(
        "<HHIIHH",
        format_tag,
        channels,
        sample_rate,
        sample_rate * block_align,
        block_align,
        bits,
    )

    fmt_chunk = b"fmt " + struct.pack("<I", len(fmt)) + fmt

    data = bytes([0x80] * (sample_count * width))
    data_chunk = b"data" + struct.pack("<I", len(data)) + data

    body = b"WAVE" + fmt_chunk + data_chunk
    raw = b"RIFF" + struct.pack("<I", len(body)) + body

    path.write_bytes(raw)

    return raw


@pytest.mark.parametrize("bits", [8, 16, 24, 32])
def test_wav_round_trip_all_integer_pcm_widths(tmp_path, bits):
    carrier = tmp_path / "carrier.wav"
    payload = tmp_path / "note.txt"
    embedded = tmp_path / "embedded.wav"
    output_dir = tmp_path / "recovered"

    original_carrier = make_wav(
        carrier,
        bits=bits,
        sample_count=5000,
        channels=2,
    )

    payload.write_bytes(b"WAV payload round trip")

    AudioPayloadProcessor.embed(
        carrier,
        payload,
        embedded,
    )

    recovered = AudioPayloadProcessor.extract(
        embedded,
        output_dir,
    )

    assert recovered.name == payload.name
    assert recovered.read_bytes() == payload.read_bytes()
    assert carrier.read_bytes() == original_carrier
    assert embedded.read_bytes()[:44] == original_carrier[:44]


def test_wav_rejects_insufficient_capacity(tmp_path):
    carrier = tmp_path / "tiny.wav"
    payload = tmp_path / "large.txt"

    make_wav(
        carrier,
        bits=8,
        sample_count=10,
    )

    payload.write_bytes(b"too large")

    with pytest.raises(
        ValueError,
        match="Insufficient WAV capacity",
    ):
        AudioPayloadProcessor.embed(
            carrier,
            payload,
            tmp_path / "out.wav",
        )


def test_wav_rejects_float_pcm(tmp_path):
    carrier = tmp_path / "float.wav"
    payload = tmp_path / "payload.txt"

    make_wav(
        carrier,
        bits=32,
        sample_count=5000,
        format_tag=3,
    )

    payload.write_bytes(b"hello")

    with pytest.raises(
        ValueError,
        match="integer PCM",
    ):
        AudioPayloadProcessor.embed(
            carrier,
            payload,
            tmp_path / "out.wav",
        )


def test_wav_without_compatible_package_is_rejected(tmp_path):
    carrier = tmp_path / "normal.wav"

    make_wav(
        carrier,
        bits=16,
        sample_count=1000,
    )

    with pytest.raises(
        ValueError,
        match="No supported payload",
    ):
        AudioPayloadProcessor.extract(
            carrier,
            tmp_path / "recovered",
        )


def test_wav_does_not_overwrite_existing_output(tmp_path):
    carrier = tmp_path / "carrier.wav"
    payload = tmp_path / "payload.txt"
    output = tmp_path / "out.wav"

    make_wav(
        carrier,
        sample_count=5000,
    )

    payload.write_bytes(b"hello")
    output.write_bytes(b"keep")

    with pytest.raises(FileExistsError):
        AudioPayloadProcessor.embed(
            carrier,
            payload,
            output,
        )

    assert output.read_bytes() == b"keep"