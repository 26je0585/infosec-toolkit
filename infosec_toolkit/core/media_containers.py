"""Bounded structure walkers that find where GIF, TIFF and Matroska data ends.

Each walker returns ``{"logical_end": int | None, "warnings": [...]}``.
``logical_end`` is None when the structure cannot be followed to a defined end,
so callers report "not checked" instead of guessing.
"""
from __future__ import annotations

import os
import struct
from pathlib import Path
from typing import Any

MAX_BLOCKS = 1_000_000
MAX_IFDS = 4096
MAX_TIFF_VALUES = 2_000_000


def budget(name: str, default: int, maximum: int) -> int:
    """Read an analysis budget from the environment, clamped to a hard maximum."""
    try:
        value = int(os.environ.get(name, default))
    except ValueError:
        return default
    return min(max(1, value), maximum)


def _result(end: int | None, warnings: list[str]) -> dict[str, Any]:
    return {"logical_end": end, "warnings": warnings}


def gif_structure(path: Path) -> dict[str, Any]:
    size = Path(path).stat().st_size
    with Path(path).open("rb") as stream:
        def need(count: int) -> bytes:
            data = stream.read(count)
            if len(data) != count:
                raise EOFError
            return data

        def skip(count: int) -> None:
            if stream.tell() + count > size:
                raise EOFError
            stream.seek(count, 1)

        def sub_blocks() -> None:
            while True:
                length = need(1)[0]
                if length == 0:
                    return
                skip(length)

        try:
            if need(6) not in (b"GIF87a", b"GIF89a"):
                return _result(None, ["Invalid GIF signature."])
            packed = need(7)[4]
            if packed & 0x80:
                skip(3 * (2 << (packed & 0x07)))
            images = 0
            for _ in range(MAX_BLOCKS):
                introducer = need(1)
                if introducer == b"\x3b":
                    warnings = [] if images else ["GIF has no image block."]
                    return _result(stream.tell(), warnings)
                if introducer == b"\x21":
                    need(1)
                    sub_blocks()
                elif introducer == b"\x2c":
                    packed = need(9)[8]
                    if packed & 0x80:
                        skip(3 * (2 << (packed & 0x07)))
                    need(1)
                    sub_blocks()
                    images += 1
                else:
                    return _result(None, [f"Unknown GIF block type at offset {stream.tell() - 1}."])
            return _result(None, ["GIF block count exceeded the inspection limit."])
        except EOFError:
            return _result(None, ["GIF is truncated before its trailer."])


_TIFF_TYPE_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8, 13: 4, 16: 8, 17: 8, 18: 8}
_TIFF_UNSIGNED = {3: "H", 4: "I", 13: "I", 16: "Q", 18: "Q"}
_TIFF_DATA_PAIRS = ((273, 279), (324, 325), (513, 514))
_TIFF_SUB_IFDS = {330, 34665, 34853, 40965}


def tiff_structure(path: Path) -> dict[str, Any]:
    """Follow every IFD and record the furthest byte that any entry references."""
    size = Path(path).stat().st_size
    warnings: list[str] = []
    with Path(path).open("rb") as stream:
        def read_at(offset: int, count: int) -> bytes:
            if offset < 0 or offset + count > size:
                raise EOFError
            stream.seek(offset)
            return stream.read(count)

        try:
            header = read_at(0, 8)
            order = {b"II": "<", b"MM": ">"}.get(header[:2])
            if order is None:
                return _result(None, ["Invalid TIFF byte-order mark."])
            magic = struct.unpack_from(order + "H", header, 2)[0]
            if magic == 42:
                big, end = False, 8
                pending = [struct.unpack_from(order + "I", header, 4)[0]]
            elif magic == 43:
                big, end = True, 16
                pending = [struct.unpack(order + "Q", read_at(8, 8))[0]]
            else:
                return _result(None, ["Invalid TIFF magic number."])
            count_format, entry_size, inline, pointer = ("Q", 20, 8, "Q") if big else ("H", 12, 4, "I")
            count_width, pointer_width = struct.calcsize(count_format), struct.calcsize(pointer)
            seen: set[int] = set()
            values_read = 0
            while pending:
                offset = pending.pop()
                if offset == 0:
                    continue
                if offset in seen:
                    warnings.append("TIFF directory chain contains a loop.")
                    continue
                if len(seen) >= MAX_IFDS:
                    return _result(None, ["TIFF directory count exceeded the inspection limit."])
                seen.add(offset)
                count = struct.unpack(order + count_format, read_at(offset, count_width))[0]
                if count > 65_535:
                    return _result(None, ["TIFF directory declares an implausible entry count."])
                table = read_at(offset + count_width, count * entry_size + pointer_width)
                end = max(end, offset + count_width + len(table))
                tags: dict[int, list[int]] = {}
                for index in range(count):
                    base = index * entry_size
                    tag, kind = struct.unpack_from(order + "HH", table, base)
                    number = struct.unpack_from(order + pointer, table, base + 4)[0]
                    width = _TIFF_TYPE_SIZES.get(kind)
                    if width is None:
                        warnings.append(f"TIFF tag {tag} uses unknown field type {kind}.")
                        continue
                    length = width * number
                    field = table[base + 4 + pointer_width: base + entry_size]
                    if length > inline:
                        value_offset = struct.unpack(order + pointer, field)[0]
                        if value_offset + length > size:
                            raise EOFError
                        end = max(end, value_offset + length)
                    wanted = tag in _TIFF_SUB_IFDS or any(tag in pair for pair in _TIFF_DATA_PAIRS)
                    if wanted and kind in _TIFF_UNSIGNED:
                        values_read += number
                        if values_read > MAX_TIFF_VALUES:
                            return _result(None, ["TIFF offset tables exceeded the inspection limit."])
                        raw = read_at(value_offset, length) if length > inline else field[:length]
                        tags[tag] = list(struct.unpack(f"{order}{number}{_TIFF_UNSIGNED[kind]}", raw))
                for offsets_tag, lengths_tag in _TIFF_DATA_PAIRS:
                    for start, length in zip(tags.get(offsets_tag, []), tags.get(lengths_tag, [])):
                        if start + length > size:
                            raise EOFError
                        end = max(end, start + length)
                for tag in _TIFF_SUB_IFDS:
                    pending.extend(tags.get(tag, []))
                pending.append(struct.unpack_from(order + pointer, table, count * entry_size)[0])
            if not seen:
                return _result(None, ["TIFF has no image directory."])
            return _result(end, warnings)
        except (EOFError, struct.error):
            return _result(None, warnings + ["TIFF references data beyond the end of the file."])


def _vint(data: bytes, keep_marker: bool) -> tuple[int, int] | None:
    if not data or data[0] == 0:
        return None
    length = 9 - data[0].bit_length()
    if len(data) < length:
        return None
    value = data[0] if keep_marker else data[0] & ((1 << (8 - length)) - 1)
    for byte in data[1:length]:
        value = (value << 8) | byte
    return value, length


def matroska_structure(path: Path) -> dict[str, Any]:
    """Walk top-level EBML elements and the direct children of each Segment."""
    size = Path(path).stat().st_size
    with Path(path).open("rb") as stream:
        def element(offset: int) -> tuple[int, int, int | None] | None:
            stream.seek(offset)
            head = stream.read(12)
            identifier = _vint(head[:4], True)
            if identifier is None:
                return None
            length = _vint(head[identifier[1]:identifier[1] + 8], False)
            if length is None:
                return None
            unknown = length[0] == (1 << (7 * length[1])) - 1
            return identifier[0], offset + identifier[1] + length[1], None if unknown else length[0]

        offset, end, segments, blocks = 0, 0, 0, 0
        while offset < size:
            item = element(offset)
            if item is None or item[0] not in {0x1A45DFA3, 0x18538067, 0xEC}:
                break
            identifier, start, length = item
            if length is None:
                return _result(None, ["An element has an unknown size, so the container end cannot be determined."])
            if start + length > size:
                return _result(None, ["A Matroska element extends beyond the end of the file (truncated)."])
            if identifier == 0x18538067:
                segments += 1
                child = start
                while child < start + length:
                    blocks += 1
                    inner = element(child)
                    if blocks > MAX_BLOCKS:
                        return _result(None, ["Matroska element count exceeded the inspection limit."])
                    if inner is None or inner[2] is None or inner[1] + inner[2] > start + length:
                        return _result(start + length, [f"Malformed Matroska element inside the segment at offset {child}."])
                    child = inner[1] + inner[2]
            offset = end = start + length
        if not segments:
            return _result(None, ["No complete Matroska segment was found."])
        return _result(end, [])


def webp_structure(path: Path) -> dict[str, Any]:
    size = Path(path).stat().st_size
    with Path(path).open("rb") as stream:
        header = stream.read(12)
    if len(header) != 12 or header[:4] != b"RIFF" or header[8:] != b"WEBP":
        return _result(None, ["Invalid WebP header."])
    declared = int.from_bytes(header[4:8], "little") + 8
    declared += declared & 1
    if declared > size:
        return _result(None, ["WebP RIFF size exceeds the physical file."])
    return _result(declared, [])


WALKERS = {
    "gif": ("GIF trailer block", gif_structure),
    "tiff": ("TIFF directory and data-offset walk", tiff_structure),
    "webp": ("WebP RIFF size field", webp_structure),
    "mkv": ("Matroska segment size", matroska_structure),
    "webm": ("Matroska segment size", matroska_structure),
}
