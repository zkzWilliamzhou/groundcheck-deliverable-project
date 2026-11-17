from __future__ import annotations

import os
import re
import time
import unittest

from groundcheck import parser, probe, safety
from tests.helpers import ROOT


def _source():
    paths = sorted((ROOT / "src" / "groundcheck").glob("*.py"))
    return "\n".join(p.read_text(encoding="utf-8") for p in paths)


class SecurityTests(unittest.TestCase):
    def test_no_dangerous_dynamic_apis(self):
        src = _source()
        for bad in ("eval(", "exec(", "os.system(", "shell=True", "pickle.", "yaml.load", "__import__("):
            self.assertNotIn(bad, src, "found %s" % bad)
        self.assertIsNone(re.search(r"(?<!\.)\bcompile\s*\(", src), "found a builtin compile call")

    def test_no_pipe_union_annotations(self):
        src = _source()
        self.assertIsNone(re.search(r":\s*[^#\n]*\|\s*None", src))

    def test_no_dead_comprehension(self):
        self.assertNotIn("if False else {}", _source())

    def test_offline_by_construction(self):
        src = _source()
        for bad in ("import socket", "import urllib", "http.client", "requests.", "urlopen"):
            self.assertNotIn(bad, src)

    def test_parser_complexity_is_linear(self):
        line = "echo " + " ".join(["a" * 500] * 60)
        start = time.monotonic()
        try:
            parser.parse_line(line, 1)
        except parser.ParseRejection:
            pass
        self.assertLess(time.monotonic() - start, 0.5)

    def test_help_flag_parser_complexity_is_linear(self):
        start = time.monotonic()
        probe.parse_help_flags("--flag " * 20000)
        self.assertLess(time.monotonic() - start, 0.5)

    def test_bounds_are_declared(self):
        self.assertGreater(safety.MAX_INPUT_BYTES, 0)
        self.assertGreater(safety.MAX_PROBE_OUTPUT_BYTES, 0)
        self.assertGreater(safety.PROBE_TIMEOUT_SECONDS, 0)
        self.assertGreater(safety.MAX_CERTIFICATE_BYTES, safety.MAX_INPUT_BYTES)

    def test_stop_slop_docs(self):
        docs = [
            ROOT / "README.md", ROOT / "CONTRIBUTING.md", ROOT / "SECURITY.md",
            ROOT / "CODE_OF_CONDUCT.md", ROOT / "CHANGELOG.md",
        ] + sorted((ROOT / "docs").rglob("*.md"))
        banned = ["Here's the thing", "simply", "really", "literally", "genuinely", "honestly", "basically", "actually", "truly"]
        for path in docs:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, "em dash in %s" % path.name)
            for word in banned:
                self.assertIsNone(re.search(r"\b" + re.escape(word) + r"\b", text, re.I), "%s in %s" % (word, path.name))
            for match in re.finditer(r"\b[A-Za-z]+ly\b", text):
                word = match.group(0).lower()
                self.assertIn(word, {"apply", "reply", "supply", "multiply", "imply", "comply", "family", "early", "likely", "friendly", "daily", "only", "ugly", "july"}, "adverb %s in %s" % (word, path.name))
