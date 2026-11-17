from __future__ import annotations

import random
import unittest

from groundcheck import parser, safety


class ParserTests(unittest.TestCase):
    def test_plain_command(self):
        cmd = parser.parse_line("git commit --amend --no-edit", 3)
        self.assertEqual(cmd.command, "git")
        self.assertEqual(cmd.args, ("commit",))
        self.assertIn("--amend", cmd.flags)
        self.assertIn("--no-edit", cmd.flags)
        self.assertEqual(cmd.line_no, 3)

    def test_prompt_prefix_and_quotes(self):
        cmd = parser.parse_line('$ echo "a b" \'c d\'', 1)
        self.assertEqual(cmd.args, ("a b", "c d"))

    def test_short_cluster(self):
        cmd = parser.parse_line("rm -rf /tmp/x", 1)
        self.assertEqual(cmd.flags, ("-r", "-f"))

    def test_separator(self):
        cmd = parser.parse_line("git status -- --upload-pack=id", 1)
        self.assertEqual(cmd.opaque_args, ("--upload-pack=id",))

    def test_rejects_execution_syntax(self):
        hostile = [
            "echo $(id)", "ls `id`", "cat <(id)", "tee >(id)", "ls;id",
            "false||id", "true&&id", "id|id", "id&", "(id)", "cat <<EOF",
            "echo $HOME", "cat $'a'", "ls *.py", "echo a\nid", "eval evil",
        ]
        for line in hostile:
            with self.subTest(line=line):
                with self.assertRaises(parser.ParseRejection):
                    parser.parse_line(line, 1)

    def test_rejects_control_characters_in_plain_and_quotes(self):
        for line in ("echo a\x00b", "echo a\x1bb", 'echo "a\x00b"', "echo a\x7fb"):
            with self.subTest(line=repr(line)):
                with self.assertRaises(parser.ParseRejection) as ctx:
                    parser.parse_line(line, 1)
                self.assertEqual(ctx.exception.code, "control-character")

    def test_rejects_unicode_command_name(self):
        with self.assertRaises(parser.ParseRejection):
            parser.parse_line("\u201cecho\u201d hello", 1)
        with self.assertRaises(parser.ParseRejection):
            parser.parse_line("c\u0430t file", 1)

    def test_limits(self):
        with self.assertRaises(parser.ParseRejection):
            parser.parse_line("echo " + "a" * (safety.MAX_TOKEN_CHARS + 1), 1)
        with self.assertRaises(parser.ParseRejection):
            parser.parse_line(" ".join(["x"] * (safety.MAX_TOKENS + 1)), 1)

    def test_public_name_validator(self):
        self.assertTrue(parser.is_valid_command_name("python3.10"))
        self.assertFalse(parser.is_valid_command_name("../bin/sh"))
        self.assertFalse(parser.is_valid_command_name("-x"))

    def test_fuzz_no_crashes(self):
        rng = random.Random(0xC3F7)
        alphabet = list("abcXYZ012 \t'\"\\$`;<>&|(){}[]*?~-=#\x00\x1b\u200b\u202e\u0430")
        for _ in range(10000):
            text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 80)))
            try:
                parser.parse_line(text, 1)
            except (parser.ParseRejection, safety.SafetyError):
                pass
            except Exception as exc:
                self.fail("uncaught %s for %r" % (type(exc).__name__, text[:60]))

    def test_extract_markdown(self):
        text = "# title\n```bash\n$ echo hi\n```\nplain\n```\necho bye\n```\n"
        pairs = parser.extract_snippets(text, markdown=True)
        self.assertEqual([line for _, line in pairs], ["echo hi", "echo bye"])
