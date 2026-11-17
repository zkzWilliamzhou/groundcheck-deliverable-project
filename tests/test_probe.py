from __future__ import annotations

import os
import stat
import tempfile
import unittest
from pathlib import Path

from groundcheck import probe, safety

ROOT = Path(__file__).resolve().parents[1]


class ProbeTests(unittest.TestCase):
    def test_parse_help_flags_expands_clusters(self):
        flags = set(probe.parse_help_flags("Usage: x -abc --long\n  -V  print version"))
        self.assertTrue({"-a", "-b", "-c", "--long", "-V"}.issubset(flags))

    def test_parse_version_and_subcommands(self):
        self.assertEqual(probe.parse_version("curl 8.4.0 (x86)\nmore"), "curl 8.4.0 (x86)")
        subs = probe.parse_help_subcommands("commands:\n  commit   Record changes\n  status   Show status\n")
        self.assertEqual(subs, ("commit", "status"))

    def test_mapping_runner_is_deterministic_and_no_real_process(self):
        outcome = probe.ProbeOutcome(b"Usage: fake --zap\n", b"", 0)
        runner = probe.MappingProbeRunner({("fake", ("--help",)): outcome})
        result = runner.run("/x/fake", ["--help"], timeout_s=1.0, env={}, cwd="", max_output_bytes=100)
        self.assertEqual(result.stdout, outcome.stdout)
        self.assertEqual(runner.calls, [("fake", ("--help",))])

    def test_truncated_outcome_becomes_missing_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            os.chmod(td, 0o700)
            exe = os.path.join(td, "fake")
            with open(exe, "wb") as f:
                f.write(b"#!/bin/sh\nexit 0\n")
            os.chmod(exe, 0o700)
            outcomes = {
                ("fake", ("--help",)): probe.ProbeOutcome(b"x" * 200000, b"", 0, truncated=True),
                ("fake", ("--version",)): probe.ProbeOutcome(b"fake 1.0\n", b"", 0),
            }
            runner = probe.MappingProbeRunner(outcomes)
            cap_probe = probe.CapabilityProbe(runner, allowed=["fake"], search_dirs=[td])
            cap = cap_probe.inspect("fake")
            self.assertFalse(cap.available)
            self.assertEqual(cap.reason, "output-cap-exceeded")

    def test_resolve_rejects_world_writable_dir(self):
        with tempfile.TemporaryDirectory() as td:
            os.chmod(td, 0o777)
            exe = os.path.join(td, "fake")
            with open(exe, "wb") as f:
                f.write(b"x")
            os.chmod(exe, 0o755)
            cap_probe = probe.CapabilityProbe(probe.MappingProbeRunner({}), allowed=["fake"], search_dirs=[td])
            self.assertIsNone(cap_probe.resolve("fake"))
            self.assertIn(td, cap_probe.unsafe_dirs)

    def test_runner_uses_private_cwd_and_thread_guard(self):
        source = (ROOT / "src" / "groundcheck" / "probe.py").read_text(encoding="utf-8")
        self.assertIn("tempfile.mkdtemp", source)
        self.assertIn("_ensure_single_threaded", source)
        self.assertIn("shutil.rmtree", source)
        self.assertNotIn('"TMPDIR": "/tmp"', source)
        self.assertNotIn('cwd="/tmp"', source)

    def test_discovery_env_is_minimal(self):
        self.assertEqual(probe.DISCOVERY_ENV["LC_ALL"], "C")
        self.assertEqual(probe.DISCOVERY_ENV["HOME"], "/nonexistent")
        self.assertNotIn("LD_PRELOAD", probe.DISCOVERY_ENV)
        self.assertNotIn("PYTHONPATH", probe.DISCOVERY_ENV)
