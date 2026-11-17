from __future__ import annotations

import json
import unittest

from groundcheck import report, rules


def _result(findings=None, coverage=None, verdict=None):
    return report.make_result(
        findings or [],
        coverage or {"commands": 0, "evidence_available": 0, "unverifiable": 3, "rejected": 0, "probe_disabled": True},
        None,
        verdict,
        "stdin",
    )


class ReportTests(unittest.TestCase):
    def test_text_names_unverifiable_when_no_findings(self):
        text = report.render_text(_result())
        self.assertIn("3 command(s) lack evidence", text)
        self.assertIn("does not say a command is safe", text)

    def test_json_is_canonical_and_parseable(self):
        text = report.render_json(_result())
        obj = json.loads(text)
        self.assertEqual(obj["schema"], report.RESULT_SCHEMA_VERSION)
        self.assertEqual(text, report.render_json(obj))

    def test_sarif_minimal_structure(self):
        log = json.loads(report.render_sarif(_result()))
        self.assertEqual(log["version"], "2.1.0")
        driver = log["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "groundcheck")
        self.assertTrue(driver["rules"])
        self.assertEqual(log["runs"][0]["results"], [])

    def test_sarif_emits_certificate_verdict(self):
        verdict = {"verdict": "incompatible", "differences": [{"command": "git", "kind": "flags-lost", "before": "--zap", "after": ""}], "checked": 1}
        log = json.loads(report.render_sarif(_result(verdict=verdict)))
        ids = [r["ruleId"] for r in log["runs"][0]["results"]]
        self.assertIn("GC009", ids)
        msg = [r["message"]["text"] for r in log["runs"][0]["results"] if r["ruleId"] == "GC009"][0]
        self.assertIn("incompatible", msg)

    def test_no_raw_controls_in_rendered_output(self):
        finding = rules.Finding("GC001", "error", "bad\x1b[2J", 1, "echo", {})
        for fmt in ("text", "json", "sarif"):
            text = report.render(_result([finding]), fmt)
            for ch in text:
                self.assertFalse(ord(ch) < 32 and ch not in "\n\t", "%s contains control %r" % (fmt, ch))

    def test_exit_codes(self):
        self.assertEqual(report.exit_code([]), 0)
        self.assertEqual(report.exit_code([rules.Finding("GC008", "note", "x", 1, "echo")]), 0)
        self.assertEqual(report.exit_code([rules.Finding("GC002", "warning", "x", 1, "echo")]), 1)
        self.assertEqual(report.exit_code([rules.Finding("GC008", "note", "x", 1, "echo")], strict=True), 1)
