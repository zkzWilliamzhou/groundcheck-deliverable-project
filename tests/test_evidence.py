from __future__ import annotations

import copy
import json
import unittest

from groundcheck import evidence, parser, probe, safety


def _base():
    snippets = [{"line_no": 1, "raw": "echo hello"}]
    commands, _ = parser.parse_all([(1, "echo hello")])
    caps = {"echo": probe.Capability("echo", True, "ok", "/usr/bin/echo", "a" * 64, "echo 1.0", ("--help",), (), "b" * 64)}
    return evidence.build_certificate(snippets, commands, caps, {"commands": 1, "rejected": 0}, [])


class EvidenceTests(unittest.TestCase):
    def test_fingerprint_is_stable(self):
        cert = _base()
        self.assertEqual(cert["fingerprint"], evidence.fingerprint(cert))
        self.assertEqual(len(cert["fingerprint"]), 64)

    def test_fingerprint_excludes_host_and_findings(self):
        cert = _base()
        other = copy.deepcopy(cert)
        other["host"] = {"platform": "Other", "machine": "x", "python": "9"}
        other["findings"] = [{"note": "changed"}]
        self.assertEqual(cert["fingerprint"], evidence.fingerprint(other))

    def test_validate_accepts_base(self):
        self.assertEqual(evidence.validate_certificate(_base())["schema"], evidence.CERT_SCHEMA_VERSION)

    def _reject(self, mutate):
        cert = _base()
        mutate(cert)
        if "fingerprint" in cert:
            cert["fingerprint"] = evidence.fingerprint(cert)
        with self.assertRaises(evidence.CertificateError):
            evidence.validate_certificate(json.loads(json.dumps(cert, ensure_ascii=False)))

    def test_validate_rejects_unknown_top_key(self):
        self._reject(lambda c: c.update({"evil": 1}))

    def test_validate_rejects_bad_fingerprint(self):
        cert = _base()
        cert["fingerprint"] = "0" * 64
        with self.assertRaises(evidence.CertificateError):
            evidence.validate_certificate(cert)

    def test_validate_rejects_control_char_in_raw(self):
        self._reject(lambda c: c["snippets"][0].update({"raw": "echo a\x00b"}))

    def test_validate_rejects_control_char_in_message(self):
        cert = _base()
        cert["findings"] = [{
            "rule_id": "GC001", "level": "error", "message": "bad\x1b[2J",
            "line_no": 1, "command": "echo", "evidence": {},
        }]
        cert["fingerprint"] = evidence.fingerprint(cert)
        with self.assertRaises(evidence.CertificateError):
            evidence.validate_certificate(cert)

    def test_validate_rejects_bad_host_tool_caps_coverage_findings(self):
        self._reject(lambda c: c["host"].update({"platform": "x" * 10000}))
        self._reject(lambda c: c["tool"].update({"evil": "x"}))
        self._reject(lambda c: c["capabilities"]["echo"].update({"evil": "x"}))
        self._reject(lambda c: c["coverage"].update({"commands": 1.5}))
        self._reject(lambda c: c.update({"findings": [{"evil": "x"}]}))
        self._reject(lambda c: c["commands"][0].update({"line_no": "1"}))
        self._reject(lambda c: c["snippets"][0].update({"line_no": True}))

    def test_validate_rejects_unknown_finding_level(self):
        cert = _base()
        cert["findings"] = [{
            "rule_id": "GC001", "level": "critical", "message": "x",
            "line_no": 1, "command": "echo", "evidence": {},
        }]
        cert["fingerprint"] = evidence.fingerprint(cert)
        with self.assertRaises(evidence.CertificateError):
            evidence.validate_certificate(cert)

    def test_verify_identical(self):
        cert = _base()
        self.assertEqual(evidence.verify_certificate(cert, copy.deepcopy(cert))["verdict"], "identical")

    def test_verify_reports_coverage_change(self):
        stored = _base()
        local = copy.deepcopy(stored)
        local["coverage"] = dict(stored["coverage"])
        local["coverage"]["rejected"] = 2
        local["fingerprint"] = evidence.fingerprint(local)
        verdict = evidence.verify_certificate(stored, local)
        self.assertTrue(any(d["kind"] == "coverage-changed" for d in verdict["differences"]))

    def test_verify_flags_lost_is_incompatible(self):
        stored = _base()
        local = copy.deepcopy(stored)
        local["capabilities"]["echo"]["flags"] = []
        local["fingerprint"] = evidence.fingerprint(local)
        self.assertEqual(evidence.verify_certificate(stored, local)["verdict"], "incompatible")

    def test_verify_missing_evidence(self):
        stored = _base()
        local = copy.deepcopy(stored)
        local["capabilities"]["echo"]["available"] = False
        local["capabilities"]["echo"]["reason"] = "probe-timeout"
        local["fingerprint"] = evidence.fingerprint(local)
        self.assertEqual(evidence.verify_certificate(stored, local)["verdict"], "missing_evidence")

    def test_large_certificate_fits_declared_cap(self):
        snippets = [{"line_no": i, "raw": "echo " + "a" * 900} for i in range(1, 101)]
        cert = evidence.build_certificate(snippets, [], {}, {"commands": 0}, [])
        text = safety.canonical_json(cert)
        self.assertGreater(len(text.encode()), 65536)
        self.assertLess(len(text.encode()), safety.MAX_CERTIFICATE_BYTES)
        evidence.validate_certificate(json.loads(text))
