"""Prompt compaction helper tests (regression: nested-tuple startswith bug)."""

import unittest

from vos.llm.compress import compact_code


class TestCompactCode(unittest.TestCase):
    def test_strips_line_and_block_comment_markers(self):
        src = (
            "// header comment\n"
            "def f():\n"
            "    return 1  # trailing comment stays (line not comment-only)\n"
            "/* block */\n"
            "g = 2\n"
        )
        out = compact_code(src)
        self.assertNotIn("// header comment", out)
        self.assertNotIn("/* block */", out)
        self.assertIn("def f():", out)
        self.assertIn("return 1  # trailing comment stays", out)
        self.assertIn("g = 2", out)

    def test_hash_comments_only_when_flagged(self):
        src = "# shebang-ish\nimport os\n# real comment\nx = 1\n"
        kept = compact_code(src, strip_hash_comments=False)
        self.assertIn("# real comment", kept)
        stripped = compact_code(src, strip_hash_comments=True)
        self.assertNotIn("# real comment", stripped)
        self.assertNotIn("# shebang-ish", stripped)
        self.assertIn("import os", stripped)
        self.assertIn("x = 1", stripped)

    def test_python_flagged_path_does_not_raise(self):
        # Regression: strip_hash_comments=True once built a nested-tuple
        # prefix list and raised TypeError inside startswith for every
        # Python-family finding (deep_thinker passed language=python).
        src = "# comment\nq = 'SELECT ' + x\n"
        out = compact_code(src, max_chars=1200, strip_hash_comments=True)
        self.assertIn("q = 'SELECT ' + x", out)
        self.assertNotIn("# comment", out)

    def test_blank_runs_collapsed_and_rstripped(self):
        src = "a = 1\n\n\n\nb = 2   \n\n"
        out = compact_code(src)
        self.assertEqual(out, "a = 1\n\nb = 2")

    def test_max_chars_cap(self):
        out = compact_code("x" * 5000, max_chars=100)
        self.assertTrue(out.endswith("... [compacted]"))
        self.assertLess(len(out), 200)

    def test_empty_and_none_safe(self):
        self.assertEqual(compact_code(""), "")
        self.assertEqual(compact_code(None), "")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
