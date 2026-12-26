from __future__ import annotations

import re
import unicodedata
from typing import Any


ZERO_WIDTH_CHARACTERS = {
    "\u200b", "\u200c", "\u200d", "\u2060", "\ufeff",
    "\u2061", "\u2062", "\u2063", "\u2064",
}
UNUSUAL_WHITESPACE = {
    "\u00a0", "\u1680", "\u2000", "\u2001", "\u2002", "\u2003",
    "\u2004", "\u2005", "\u2006", "\u2007", "\u2008", "\u2009",
    "\u200a", "\u202f", "\u205f", "\u3000",
}
BIDI_FORMATTING_CONTROLS = {
    "\u061c", "\u200e", "\u200f", "\u202a", "\u202b", "\u202c",
    "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069",
}
CONFUSABLE_LOOKALIKES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "у": "y", "і": "i", "ј": "j", "ӏ": "l", "к": "k", "м": "m",
    "т": "t", "в": "b", "н": "h", "ѕ": "s", "ԁ": "d", "ԛ": "q",
    "ԝ": "w", "ԍ": "g", "һ": "h", "օ": "o", "ɑ": "a", "ɡ": "g",
    "ɪ": "i", "ⅼ": "l", "ⅰ": "i", "Α": "A", "Β": "B", "Ε": "E",
    "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N",
    "Ο": "O", "Ρ": "P", "Τ": "T", "Χ": "X", "Υ": "Y",
    # Uppercase Cyrillic lookalikes are common in otherwise Latin identifiers.
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H",
    "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X", "У": "Y",
    "І": "I", "Ј": "J", "Ѕ": "S", "Ԝ": "W",
    # Full-width Latin letters and digits normalise to ordinary ASCII forms.
    **{chr(code): chr(code - 0xFEE0) for code in range(0xFF01, 0xFF5F)},
}


def _script_name(character: str) -> str | None:
    if not character.isalpha():
        return None
    name = unicodedata.name(character, "")
    for script in ("LATIN", "CYRILLIC", "GREEK", "ARABIC", "HEBREW", "DEVANAGARI", "HIRAGANA", "KATAKANA", "CJK"):
        if script in name:
            return script.title()
    return "Other"


def _mixed_script_tokens(text: str) -> list[dict[str, Any]]:
    tokens = re.findall(r"[^\W_]+", text, flags=re.UNICODE)
    results: list[dict[str, Any]] = []
    for token in tokens:
        scripts = sorted({script for char in token if (script := _script_name(char))})
        if len(scripts) > 1:
            results.append({
                "token": token[:120],
                "scripts": scripts,
                "code_points": [f"U+{ord(char):04X}" for char in token[:120]],
            })
    return results[:500]


def analyze_text_content(text: str) -> dict[str, Any]:
    """Summarize text structure and potentially unusual Unicode indicators."""
    lines = text.splitlines()
    words = re.findall(r"\b\w+\b", text, flags=re.UNICODE)
    zero_width_counts = {
        f"U+{ord(char):04X}": text.count(char)
        for char in sorted(ZERO_WIDTH_CHARACTERS) if char in text
    }
    whitespace_counts = {
        f"U+{ord(char):04X}": text.count(char)
        for char in sorted(UNUSUAL_WHITESPACE) if char in text
    }
    bidi_counts = {
        f"U+{ord(char):04X}": text.count(char)
        for char in sorted(BIDI_FORMATTING_CONTROLS) if char in text
    }
    repeated_spaces = sum(len(match.group(0)) - 1 for match in re.finditer(r" {2,}", text))
    trailing_lines = sum(1 for line in lines if line.rstrip(" \t") != line)
    control_counts: dict[str, int] = {}
    category_counts: dict[str, int] = {}
    for char in text:
        category = unicodedata.category(char)
        category_counts[category] = category_counts.get(category, 0) + 1
        if category == "Cc" and char not in "\t\n\r\f":
            point = f"U+{ord(char):04X}"
            control_counts[point] = control_counts.get(point, 0) + 1
    mixed_tokens = _mixed_script_tokens(text)
    confusable_counts: dict[str, int] = {}
    confusable_examples: list[dict[str, str]] = []
    for index, character in enumerate(text):
        replacement = CONFUSABLE_LOOKALIKES.get(character)
        if replacement is not None:
            point = f"U+{ord(character):04X}"
            confusable_counts[point] = confusable_counts.get(point, 0) + 1
            if len(confusable_examples) < 500:
                confusable_examples.append({
                    "position": index,
                    "character": character,
                    "code_point": point,
                    "latin_lookalike": replacement,
                })
    line_ending_counts = {
        "CRLF": text.count("\r\n"),
        "LF_only": text.count("\n") - text.count("\r\n"),
        "CR_only": text.count("\r") - text.count("\r\n"),
    }
    return {
        "character_count": len(text),
        "word_count": len(words),
        "line_count": len(lines),
        "unicode_category_counts": dict(sorted(category_counts.items())),
        "line_ending_counts": line_ending_counts,
        "zero_width_character_count": sum(zero_width_counts.values()),
        "zero_width_characters": zero_width_counts,
        "bidi_control_character_count": sum(bidi_counts.values()),
        "bidi_control_characters": bidi_counts,
        "unusual_whitespace_count": sum(whitespace_counts.values()),
        "unusual_whitespace_characters": whitespace_counts,
        "repeated_ascii_space_extra_count": repeated_spaces,
        "trailing_whitespace_line_count": trailing_lines,
        "tab_character_count": text.count("\t"),
        "nonstandard_control_character_count": sum(control_counts.values()),
        "nonstandard_control_characters": control_counts,
        "mixed_script_token_count": len(mixed_tokens),
        "mixed_script_tokens": mixed_tokens,
        "confusable_lookalike_count": sum(confusable_counts.values()),
        "confusable_lookalike_characters": confusable_counts,
        "confusable_lookalike_examples": confusable_examples,
        "interpretation_note": (
            "These are text-structure indicators. They can occur naturally in multilingual "
            "text, typography or document formatting and require human review."
        ),
    }
