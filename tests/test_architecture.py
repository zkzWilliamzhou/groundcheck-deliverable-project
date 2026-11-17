from __future__ import annotations

import subprocess
import sys
import unittest

from tests.helpers import ROOT


class ArchitectureTests(unittest.TestCase):
    def test_pipeline_module_replaces_shallow_version_module(self):
        self.assertTrue((ROOT / "src" / "groundcheck" / "pipeline.py").is_file())
        self.assertFalse((ROOT / "src" / "groundcheck" / "version.py").exists())

    def test_glossary_records_pipeline_term(self):
        text = (ROOT / "GLOSSARY.md").read_text(encoding="utf-8")
        self.assertIn("Pipeline", text)

    def test_architecture_review_exists(self):
        html = (ROOT / "docs" / "ARCHITECTURE_REVIEW.html").read_text(encoding="utf-8")
        self.assertIn("deletion test", html)
        self.assertIn("mermaid", html)

    def test_contract_baseline_is_unchanged(self):
        proc = subprocess.run(
            [sys.executable, "tools/contract_baseline.py", "verify"],
            cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout.decode() + proc.stderr.decode())
