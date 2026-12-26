from __future__ import annotations

import errno
import os
import stat
import unicodedata
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO, Iterator


def sanitize_terminal_text(value: object) -> str:
    """Escape terminal control characters in untrusted text before displaying it."""
    text = str(value)
    output: list[str] = []
    for character in text:
        category = unicodedata.category(character)
        codepoint = ord(character)
        if category in {"Cc", "Cf"}:
            if character == "\n":
                output.append("\\n")
            elif character == "\r":
                output.append("\\r")
            elif character == "\t":
                output.append("\\t")
            else:
                output.append(f"\\x{codepoint:02x}" if codepoint <= 0xFF else f"\\u{codepoint:04x}")
        elif category == "Cs":
            output.append(f"\\u{codepoint:04x}")
        else:
            output.append(character)
    return "".join(output)


@contextmanager
def exclusive_binary_file(path: Path) -> Iterator[BinaryIO]:
    """Create a new file without following symlinks or overwriting anything.

    The file is removed on failure only when the path still refers to the inode
    created by this context. This also avoids deleting a replacement file.
    """
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    # Windows' O_CREAT | O_EXCL handling does not consistently reject a
    # dangling symbolic link. lstat() observes the link itself (not its target)
    # on every supported platform. Keep O_EXCL as the atomic second check to
    # close the ordinary create race after this preflight.
    try:
        target.lstat()
    except FileNotFoundError:
        pass
    else:
        raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), str(target))
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    descriptor = os.open(target, flags, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)
    created = os.fstat(descriptor)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            yield stream
    except BaseException:
        try:
            current = target.lstat()
            if current.st_dev == created.st_dev and current.st_ino == created.st_ino:
                target.unlink()
        except FileNotFoundError:
            pass
        raise


def write_bytes_exclusive(path: Path, data: bytes) -> Path:
    target = Path(path)
    with exclusive_binary_file(target) as stream:
        stream.write(data)
    return target
