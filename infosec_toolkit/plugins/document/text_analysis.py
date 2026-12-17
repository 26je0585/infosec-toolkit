from __future__ import annotations

import re
import unicodedata
from typing import Any


ZERO_WIDTH_CHARACTERS = {
    "\u200b",  # ZERO WIDTH SPACE
    "\u200c",  # ZERO WIDTH NON-JOINER
    "\u200d",  # ZERO WIDTH JOINER
    "\u2060",  # WORD JOINER
    "\ufeff",  # ZERO WIDTH NO-BREAK SPACE / BOM
}

UNUSUAL_WHITESPACE = {
    "\u00a0",  # NO-BREAK SPACE
    "\u1680",  # OGHAM SPACE MARK
    "\u2000", "\u2001", "\u2002", "\u2003", "\u2004",
    "\u2005", "\u2006", "\u2007", "\u2008", "\u2009",
    "\u200a", "\u202f", "\u205f", "\u3000",
}


def _script_name(character: str) -> str | None:
    """Return a broad script label for Latin, Greek or Cyrillic letters."""
    if not character.isalpha():
        return None
    unicode_name = unicodedata.name(character, "")
    for script in ("LATIN", "CYRILLIC", "GREEK"):
        if script in unicode_name:
            return script.title()
    return "Other"


def _mixed_script_token_count(text: str) -> int:
    """Count words that contain letters from multiple detected scripts."""
    tokens = re.findall(r"[^\W_]+", text, flags=re.UNICODE)
    mixed_count = 0
    for token in tokens:
        scripts = {
            script
            for character in token
            if (script := _script_name(character)) is not None
        }
        if len(scripts) > 1:
            mixed_count += 1
    return mixed_count


def analyze_text_content(text: str) -> dict[str, Any]:
    """Count text structure and potentially unusual Unicode characters."""
    lines = text.splitlines()
    if text and not lines:
        lines = [text]

    words = re.findall(r"\b\w+\b", text, flags=re.UNICODE)
    zero_width_counts = {
        f"U+{ord(character):04X}": text.count(character)
        for character in sorted(ZERO_WIDTH_CHARACTERS)
        if character in text
    }
    unusual_whitespace_counts = {
        f"U+{ord(character):04X}": text.count(character)
        for character in sorted(UNUSUAL_WHITESPACE)
        if character in text
    }

    repeated_spaces = sum(
        len(match.group(0)) - 1
        for match in re.finditer(r" {2,}", text)
    )
    trailing_whitespace_lines = sum(
        1 for line in lines if line.rstrip(" \t") != line
    )

    nonstandard_controls = []
    for character in text:
        category = unicodedata.category(character)
        if category == "Cc" and character not in "\t\n\r\f":
            code_point = f"U+{ord(character):04X}"
            nonstandard_controls.append(code_point)

    control_counts: dict[str, int] = {}
    for code_point in nonstandard_controls:
        control_counts[code_point] = control_counts.get(code_point, 0) + 1

    return {
        "character_count": len(text),
        "word_count": len(words),
        "line_count": len(lines),
        "zero_width_character_count": sum(zero_width_counts.values()),
        "zero_width_characters": zero_width_counts,
        "unusual_whitespace_count": sum(unusual_whitespace_counts.values()),
        "unusual_whitespace_characters": unusual_whitespace_counts,
        "repeated_ascii_space_extra_count": repeated_spaces,
        "trailing_whitespace_line_count": trailing_whitespace_lines,
        "tab_character_count": text.count("\t"),
        "nonstandard_control_character_count": len(nonstandard_controls),
        "nonstandard_control_characters": control_counts,
        "mixed_script_token_count": _mixed_script_token_count(text),
        "interpretation_note": (
            "These are text-structure indicators. They may be normal formatting "
            "or language features and require human review."
        ),
    }
