from __future__ import annotations

import json
import unittest

from groundcheck import safety


class SafetyTests(unittest.TestCase):
    def test_canonical_json_escapes_non_ascii(self):
        text = safety.canonical_json({"raw": "echo \u202e"})
        self.assertIn("\\u202e", text)
        self.assertNotIn("\u202e", text)
        self.assertEqual(json.loads(text)["raw"], "echo \u202e")

    def test_sanitize_display_removes_ansi_and_controls(self):
        raw = "ok\x1b[31mred\x1b]0;title\x07\n\x00end"
        clean = safety.sanitize_display(raw)
        self.assertNotIn("\x1b", clean)
        self.assertNotIn("\x00", clean)
        self.assertIn("\\u0000", clean)
        self.assertIn("ok", clean)

    def test_suspicious_codepoints_finds_bidi_and_cyrillic(self):
        traps = safety.suspicious_codepoints("c\u0430t --help\u202e")
        self.assertTrue(any("confusable" in t for t in traps))
        self.assertTrue(any("invisible-format" in t for t in traps))

    def test_validate_input_bounds(self):
        with self.assertRaises(safety.SafetyError):
            safety.validate_input(b"x" * (safety.MAX_INPUT_BYTES + 1))
        with self.assertRaises(safety.SafetyError):
            safety.validate_input(b"bad\rline")
        with self.assertRaises(safety.SafetyError):
            safety.validate_input(b"bad\x00line")
        self.assertIn("ok", safety.validate_input("ok\r\nline".encode()))

    def test_safe_relative_uri(self):
        self.assertEqual(safety.safe_relative_uri("/etc/../tmp/x\\y"), "tmp/x/y")
        self.assertEqual(safety.safe_relative_uri(""), "stdin")
