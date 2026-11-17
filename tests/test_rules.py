from __future__ import annotations

import unittest

from groundcheck import parser, probe, rules


def _caps(name, flags=(), subs=()):
    return {
        name: probe.Capability(
            name=name, available=True, reason="ok", resolved_path="/usr/bin/" + name,
            sha256="a" * 64, version=name + " 1.0", flags=tuple(flags),
            subcommands=tuple(subs), help_hash="b" * 64,
        )
    }


class RuleTests(unittest.TestCase):
    def test_gc001_when_binary_missing(self):
        commands, rejections = parser.parse_all([(1, "ghost --zap")])
        result = rules.analyze(commands, rejections, {}, [{"line_no": 1, "raw": "ghost --zap"}], False)
        self.assertTrue(any(f.rule_id == "GC001" for f in result.findings))

    def test_gc002_flag_not_in_help(self):
        commands, rejections = parser.parse_all([(1, "git --zap")])
        result = rules.analyze(commands, rejections, _caps("git", flags=("--help",)), [{"line_no": 1, "raw": "git --zap"}], False)
        self.assertTrue(any(f.rule_id == "GC002" and "--zap" in f.message for f in result.findings))

    def test_subcommand_flags_are_not_compared_to_top_level_help(self):
        commands, rejections = parser.parse_all([(1, "git commit --amend")])
        caps = _caps("git", flags=("--help",), subs=("commit",))
        result = rules.analyze(commands, rejections, caps, [{"line_no": 1, "raw": "git commit --amend"}], False)
        self.assertFalse(any(f.rule_id == "GC002" for f in result.findings))
        self.assertTrue(any(f.rule_id == "GC008" and "subcommand" in f.message for f in result.findings))
        self.assertEqual(result.coverage["subcommand_flags_unchecked"], 1)

    def test_gc003_unknown_subcommand(self):
        commands, rejections = parser.parse_all([(1, "git frobnicate")])
        caps = _caps("git", flags=("--help",), subs=("commit", "status"))
        result = rules.analyze(commands, rejections, caps, [{"line_no": 1, "raw": "git frobnicate"}], False)
        self.assertTrue(any(f.rule_id == "GC003" for f in result.findings))

    def test_gc005_rejection(self):
        commands, rejections = parser.parse_all([(1, "echo $(id)")])
        result = rules.analyze(commands, rejections, {}, [{"line_no": 1, "raw": "echo $(id)"}], True)
        self.assertTrue(any(f.rule_id == "GC005" for f in result.findings))

    def test_gc006_scoped_to_command_and_flag_tokens(self):
        greek = [(1, "echo \u03b1\u03b8\u03ae\u03bd\u03b1")]
        commands, rejections = parser.parse_all(greek)
        result = rules.analyze(commands, rejections, {}, [{"line_no": 1, "raw": greek[0][1]}], True)
        self.assertFalse(any(f.rule_id == "GC006" for f in result.findings))

        smart = [(1, "\u201cecho\u201d hello")]
        commands, rejections = parser.parse_all(smart)
        result = rules.analyze(commands, rejections, {}, [{"line_no": 1, "raw": smart[0][1]}], True)
        self.assertTrue(any(f.rule_id == "GC006" for f in result.findings))

        flag_trap = [(1, "git \u2013help")]
        commands, rejections = parser.parse_all(flag_trap)
        result = rules.analyze(commands, rejections, {}, [{"line_no": 1, "raw": flag_trap[0][1]}], True)
        self.assertTrue(any(f.rule_id == "GC006" for f in result.findings))

    def test_gc007_destructive_and_network(self):
        commands, rejections = parser.parse_all([(1, "rm -rf /tmp/x"), (2, "curl https://example.com")])
        result = rules.analyze(commands, rejections, {}, [{"line_no": 1, "raw": "rm -rf /tmp/x"}, {"line_no": 2, "raw": "curl x"}], True)
        self.assertTrue(any(f.rule_id == "GC007" and f.level == "warning" for f in result.findings))
        self.assertTrue(any(f.rule_id == "GC007" and f.level == "note" for f in result.findings))

    def test_gc008_probe_disabled_is_note_not_pass(self):
        commands, rejections = parser.parse_all([(1, "echo hi")])
        result = rules.analyze(commands, rejections, {}, [{"line_no": 1, "raw": "echo hi"}], True)
        self.assertTrue(any(f.rule_id == "GC008" for f in result.findings))
        self.assertTrue(result.coverage["probe_disabled"])

    def test_gc009_exists_for_sarif_verdict(self):
        ids = [r.rule_id for r in rules.REGISTRY._rules]
        self.assertIn("GC009", ids)

    def test_findings_are_bounded_and_sorted(self):
        snippets = [(i, "echo $(id)") for i in range(1, 600)]
        commands, rejections = parser.parse_all(snippets)
        result = rules.analyze(commands, rejections, {}, [{"line_no": i, "raw": "echo $(id)"} for i in range(1, 600)], True)
        self.assertLessEqual(len(result.findings), 500)
        keys = [(f.line_no, f.rule_id, f.command, f.message) for f in result.findings]
        self.assertEqual(keys, sorted(keys))
