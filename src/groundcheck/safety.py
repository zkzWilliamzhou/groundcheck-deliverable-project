"""Bounds and sanitisation for every untrusted byte entering the program.

Nothing in this module executes code, opens a socket, or writes a file.
All limits live here so a reviewer can audit them in one place.
"""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from typing import Any, Dict, Iterable, List

MAX_INPUT_BYTES = 64 * 1024
MAX_LINES = 200
MAX_LINE_CHARS = 4096
MAX_TOKENS = 64
MAX_TOKEN_CHARS = 512
MAX_PROBE_OUTPUT_BYTES = 128 * 1024
MAX_HELP_TEXT_CHARS = 200_000
PROBE_TIMEOUT_SECONDS = 2.0
MAX_CERTIFICATE_BYTES = 256 * 1024
MAX_CERTIFICATE_STR = 4096
MAX_FINDINGS = 500
MAX_BINARY_HASH_BYTES = 16 * 1024 * 1024
MAX_DISPLAY_CHARS = 2000

_ANSI_CSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ANSI_OSC = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_SIMPLE = re.compile(r"\x1b[@-Z\\-_]")

SMART_OR_CONFUSABLE_RANGES = (
    (0x0370, 0x03FF),  # Greek, commonly used for Latin homoglyphs
    (0x0400, 0x052F),  # Cyrillic
    (0x2000, 0x206F),  # smart punctuation, zero width, bidi controls, dashes
    (0x2212, 0x2212),  # mathematical minus sign
    (0xFE00, 0xFE0F),  # variation selectors
    (0xFE63, 0xFE63),  # small hyphen minus
    (0xFEFF, 0xFEFF),  # byte order mark
    (0xFF01, 0xFF0D),  # fullwidth punctuation
)


class SafetyError(Exception):
    """Raised when input violates a hard bound."""


def canonical_json(value: Any) -> str:
    """ASCII-escaped canonical JSON. A terminal can print it without control tricks."""
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def clip_bytes(data: bytes, cap: int) -> bytes:
    return data[:cap]


def _is_control(ch: str) -> bool:
    code = ord(ch)
    if ch in ("\t", "\n"):
        return False
    if code < 32 or 127 <= code <= 159:
        return True
    return unicodedata.category(ch) in ("Cf", "Cc", "Cs", "Co", "Cn")


def sanitize_display(text: str, limit: int = MAX_DISPLAY_CHARS) -> str:
    """Render untrusted text with no raw control characters.

    Terminal escape sequences, bidi overrides, NUL and C0 controls become
    visible escape text. Output is truncated to a fixed ceiling.
    """
    cleaned = _ANSI_OSC.sub("", text)
    cleaned = _ANSI_CSI.sub("", cleaned)
    cleaned = _ANSI_SIMPLE.sub("", cleaned)
    out: List[str] = []
    for ch in cleaned:
        if _is_control(ch):
            out.append("\\u%04x" % ord(ch))
        else:
            out.append(ch)
        if len(out) >= limit:
            break
    return "".join(out)


def suspicious_codepoints(text: str) -> List[str]:
    """Return human-readable descriptions of copy-paste traps in a snippet."""
    found: List[str] = []
    seen = set()
    for ch in text:
        code = ord(ch)
        if code in seen:
            continue
        label = None
        if unicodedata.category(ch) in ("Cf", "Cc", "Cs", "Co"):
            label = "invisible-format-U+%04X" % code
        elif code == 0x00AD:
            label = "soft-hyphen-U+00AD"
        else:
            for low, high in SMART_OR_CONFUSABLE_RANGES:
                if low <= code <= high:
                    label = "confusable-U+%04X" % code
                    break
        if label:
            seen.add(code)
            found.append(label)
    return found


def validate_input(data: bytes) -> str:
    """Decode and bound raw input bytes. Never normalises away a trap silently."""
    if len(data) > MAX_INPUT_BYTES:
        raise SafetyError("input-too-large: %d bytes exceeds %d" % (len(data), MAX_INPUT_BYTES))
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise SafetyError("invalid-utf-8: input must be UTF-8")
    text = text.replace("\r\n", "\n")
    if "\r" in text:
        raise SafetyError("bare-carriage-return")
    for ch in text:
        code = ord(ch)
        if ch in ("\t", "\n"):
            continue
        if code < 32 or code == 127:
            raise SafetyError("control-character-U+%04X" % code)
    lines = text.split("\n")
    if len(lines) > MAX_LINES:
        raise SafetyError("too-many-lines: %d exceeds %d" % (len(lines), MAX_LINES))
    for line in lines:
        if len(line) > MAX_LINE_CHARS:
            raise SafetyError("line-too-long: %d exceeds %d" % (len(line), MAX_LINE_CHARS))
    return text


def safe_relative_uri(value: str) -> str:
    """Turn a source path into a portable, repository-relative SARIF URI."""
    cleaned = sanitize_display(value, 512)
    cleaned = cleaned.replace("\\", "/")
    parts: List[str] = []
    for part in cleaned.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    joined = "/".join(parts)
    if not joined:
        return "stdin"
    return joined


def bounded_join(items: Iterable[str], cap: int = 64) -> str:
    return " ".join(list(items)[:cap])
