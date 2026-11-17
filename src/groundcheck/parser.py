"""A deterministic, non-recursive tokenizer for a deliberately small shell subset.

The parser never builds an argv for execution. It produces a data structure that
rules and certificates inspect. Anything that could imply evaluation is rejected
with a specific code instead of being interpreted.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import List, Sequence, Tuple

from . import safety

_COMMAND_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_LONG_FLAG_RE = re.compile(r"--[A-Za-z][A-Za-z0-9-]{0,63}\Z")
_SHORT_CLUSTER_RE = re.compile(r"-[A-Za-z0-9]{2,31}\Z")
_SHORT_FLAG_RE = re.compile(r"-[A-Za-z0-9]\Z")

_REJECT = {
    ";": "control-operator",
    "&": "control-operator",
    "|": "control-operator",
    "<": "redirection",
    ">": "redirection",
    "(": "grouping",
    ")": "grouping",
    "{": "grouping",
    "}": "grouping",
    "$": "substitution",
    "`": "substitution",
    "*": "glob",
    "?": "glob",
    "[": "glob",
    "]": "glob",
    "~": "expansion",
    "!": "expansion",
}

FORBIDDEN_COMMANDS = frozenset(
    ("eval", "exec", "source", ".", "command", "builtin", "declare", "typeset",
     "export", "readonly", "env", "sudo", "xargs", "sh", "bash", "dash", "zsh", "fish")
)


class ParseRejection(Exception):
    """A snippet contains syntax outside the supported, non-executing subset."""

    def __init__(self, code: str, message: str, position: int = -1):
        super().__init__(message)
        self.code = code
        self.message = message
        self.position = position

    def to_dict(self) -> dict:
        return {"code": self.code, "message": self.message, "position": self.position}


@dataclass(frozen=True)
class ParsedCommand:
    line_no: int
    raw: str
    command: str
    tokens: Tuple[str, ...]
    flags: Tuple[str, ...]
    args: Tuple[str, ...]
    opaque_args: Tuple[str, ...]

    @property
    def normalized(self) -> str:
        return " ".join(self.tokens)

    def to_dict(self) -> dict:
        return {
            "line_no": self.line_no,
            "raw": self.raw,
            "command": self.command,
            "normalized": self.normalized,
            "flags": list(self.flags),
            "args": list(self.args),
            "opaque_args": list(self.opaque_args),
        }


def is_valid_command_name(name: str) -> bool:
    """Public validator for allowlist values and command identities."""
    return bool(_COMMAND_RE.fullmatch(name))


def _is_c0_control(ch: str) -> bool:
    """Reject C0, DEL, C1, and other control categories. Keep Cf as evidence."""
    code = ord(ch)
    if ch in ("\t", "\n"):
        return False
    if code < 32 or code == 127:
        return True
    return unicodedata.category(ch) in ("Cc", "Cs", "Co", "Cn")


def tokenize(line: str) -> List[str]:
    """Split one line into literal tokens. No expansion, no recursion, no shell."""
    tokens: List[str] = []
    buf: List[str] = []
    state = "plain"
    i = 0
    n = len(line)

    def flush() -> None:
        if not buf:
            return
        token = "".join(buf)
        if len(token) > safety.MAX_TOKEN_CHARS:
            raise ParseRejection("token-too-long", "token exceeds %d characters" % safety.MAX_TOKEN_CHARS, i)
        if len(tokens) >= safety.MAX_TOKENS:
            raise ParseRejection("too-many-tokens", "line exceeds %d tokens" % safety.MAX_TOKENS, i)
        tokens.append(token)
        buf.clear()

    while i < n:
        ch = line[i]
        if state == "plain":
            if ch in " \t":
                flush()
                i += 1
                continue
            if ch == "#":
                break
            if ch in _REJECT:
                raise ParseRejection(_REJECT[ch], "unsupported shell construct %r" % ch, i)
            if ch == "'":
                flush()
                state = "single"
                i += 1
                continue
            if ch == '"':
                flush()
                state = "double"
                i += 1
                continue
            if ch == "\\":
                if i + 1 >= n:
                    raise ParseRejection("trailing-escape", "line ends with a backslash", i)
                buf.append(line[i + 1])
                i += 2
                continue
            if _is_c0_control(ch):
                raise ParseRejection("control-character", "C0 control outside quotes", i)
            buf.append(ch)
            i += 1
            continue
        if state == "single":
            if ch == "'":
                state = "plain"
                i += 1
                continue
            if _is_c0_control(ch):
                raise ParseRejection("control-character", "C0 control inside quotes", i)
            buf.append(ch)
            i += 1
            continue
        # double quoted
        if ch == '"':
            state = "plain"
            i += 1
            continue
        if ch in "$`!":
            raise ParseRejection("expansion", "expansion is not allowed inside quotes", i)
        if ch == "\\":
            if i + 1 >= n:
                raise ParseRejection("trailing-escape", "line ends with a backslash", i)
            nxt = line[i + 1]
            if nxt in ('"', "\\", "$", "`"):
                buf.append(nxt)
            else:
                buf.append("\\")
                buf.append(nxt)
            i += 2
            continue
        if _is_c0_control(ch):
            raise ParseRejection("control-character", "C0 control inside quotes", i)
        buf.append(ch)
        i += 1

    if state != "plain":
        raise ParseRejection("unterminated-quote", "quote was not closed", n)
    flush()
    return tokens


def parse_line(line: str, line_no: int = 1) -> ParsedCommand:
    """Parse one non-empty line into a ParsedCommand. Raises ParseRejection."""
    stripped = line.strip()
    if stripped.startswith("$ "):
        stripped = stripped[2:].strip()
    if not stripped:
        raise ParseRejection("empty", "empty snippet", line_no)
    if "\n" in stripped or "\r" in stripped:
        raise ParseRejection("control-character", "newline inside snippet", line_no)
    tokens = tokenize(stripped)
    if not tokens:
        raise ParseRejection("empty", "empty snippet", line_no)
    name = tokens[0]
    if not is_valid_command_name(name):
        raise ParseRejection("command-name", "command name is not a plain ASCII basename", line_no)
    if name in FORBIDDEN_COMMANDS:
        raise ParseRejection("forbidden-command", "command name is an execution wrapper", line_no)
    flags: List[str] = []
    args: List[str] = []
    opaque: List[str] = []
    after_separator = False
    for token in tokens[1:]:
        if after_separator:
            opaque.append(token)
            continue
        if token == "--":
            after_separator = True
            continue
        if token.startswith("-") and len(token) > 1:
            head = token.split("=", 1)[0]
            if _LONG_FLAG_RE.fullmatch(head):
                flags.append(head)
            elif _SHORT_CLUSTER_RE.fullmatch(head):
                flags.extend("-" + c for c in head[1:])
            elif _SHORT_FLAG_RE.fullmatch(head):
                flags.append(head)
            else:
                opaque.append(token)
        else:
            args.append(token)
    return ParsedCommand(
        line_no=line_no,
        raw=stripped,
        command=name,
        tokens=tuple(tokens),
        flags=tuple(flags),
        args=tuple(args),
        opaque_args=tuple(opaque),
    )


def extract_snippets(text: str, markdown: bool = False) -> List[Tuple[int, str]]:
    """Return (line_number, line) pairs from plain text or Markdown fences."""
    out: List[Tuple[int, str]] = []
    in_fence = False
    for line_no, raw in enumerate(text.split("\n"), 1):
        line = raw.strip()
        if markdown:
            if line.startswith("```"):
                in_fence = not in_fence
                continue
            if not in_fence:
                continue
        if not line or line.startswith("#"):
            continue
        if line.startswith("$ "):
            line = line[2:].strip()
        if not line:
            continue
        out.append((line_no, line))
        if len(out) > safety.MAX_LINES:
            raise safety.SafetyError("too-many-commands")
    return out


def parse_all(snippets: Sequence[Tuple[int, str]]):
    """Return (commands, rejections). Rejections are (line_no, raw, ParseRejection)."""
    commands: List[ParsedCommand] = []
    rejections: List[Tuple[int, str, ParseRejection]] = []
    for line_no, raw in snippets:
        try:
            commands.append(parse_line(raw, line_no))
        except ParseRejection as exc:
            rejections.append((line_no, raw, exc))
    return commands, rejections
