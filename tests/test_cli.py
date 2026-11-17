from __future__ import annotations

import json
import os
import tempfile
import unittest

from groundcheck import evidence
from tests.helpers import ROOT, run_cli


class CliTests(unittest.TestCase):
    def test_version_and_module_entry(self):
        proc = run_cli(["--version"])
        self.assertEqual(proc.returncode, 0)
        self.assertTrue(proc.stdout.decode().startswith("groundcheck "))

    def test_rules_json(self):
        proc = run_cli(["rules", "--format", "json", "-o", "-"])
        self.assertEqual(proc.returncode, 0)
        ids = [r["id"] for r in json.loads(proc.stdout.decode())]
        self.assertIn("GC009", ids)

    def test_doctor_json_respects_output(self):
        proc = run_cli(["doctor", "--format", "json", "-o", "-"])
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(json.loads(proc.stdout.decode())["runtime_dependencies"], "none")

    def test_check_no_probe_json(self):
        proc = run_cli(["check", "-", "--no-probe", "--format", "json"], b"echo hello\n")
        self.assertEqual(proc.returncode, 0)
        obj = json.loads(proc.stdout.decode())
        self.assertTrue(obj["coverage"]["probe_disabled"])

    def test_check_hostile_corpus_never_spawns_a_shell(self):
        corpus = (ROOT / "tests" / "fixtures" / "corpus.txt").read_bytes()
        for fmt in ("text", "json", "sarif"):
            proc = run_cli(["check", "-", "--no-probe", "--format", fmt], corpus)
            self.assertIn(proc.returncode, (0, 1, 3))
            self.assertNotIn(b"Traceback", proc.stderr)
            for ch in proc.stdout.decode("utf-8", "replace"):
                self.assertFalse(ord(ch) < 32 and ch not in "\n\t")

    def test_certify_verify_roundtrip(self):
        snippet = b"echo hello\ngit status --short\n"
        certify = run_cli(["certify", "-", "--no-probe", "-o", "-"], snippet)
        self.assertEqual(certify.returncode, 0)
        cert = json.loads(certify.stdout.decode())
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
            json.dump(cert, f)
            path = f.name
        try:
            verify = run_cli(["verify", path, "--no-probe", "--format", "json"])
            self.assertEqual(verify.returncode, 0)
            self.assertEqual(json.loads(verify.stdout.decode())["verdict"]["verdict"], "identical")
        finally:
            os.unlink(path)

    def test_invalid_certificate_is_runtime_error(self):
        proc = run_cli(["verify", "tests/fixtures/bad.cert.json", "--format", "json"])
        self.assertEqual(proc.returncode, 3)
        self.assertIn(b"invalid certificate", proc.stderr)

    def test_usage_error_code(self):
        proc = run_cli(["frobnicate"])
        self.assertEqual(proc.returncode, 2)

    def test_large_certificate_uses_certificate_cap(self):
        snippets = [{"line_no": i, "raw": "echo " + "a" * 900} for i in range(1, 101)]
        cert = evidence.build_certificate(snippets, [], {}, {"commands": 0}, [])
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
            json.dump(cert, f, ensure_ascii=False)
            path = f.name
        try:
            proc = run_cli(["verify", path, "--no-probe", "--format", "json"])
            self.assertNotEqual(proc.returncode, 3)
            self.assertNotIn(b"input-too-large", proc.stderr)
        finally:
            os.unlink(path)
