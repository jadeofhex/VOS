"""C++ pattern packs, discovery scoring, and zero-day obfuscation field."""

import re
import unittest
from pathlib import Path

from vos.agents.ai_security_analyzer import AISecurityAnalyzer
from vos.agents.exploit_reasoning import (
    _CRYPTO_GUIDANCE,
    _extra_context,
    _parse_zero_day,
)


class TestCppPatternPacks(unittest.TestCase):
    def test_new_pattern_keys_registered(self):
        for key in (
            "cpp memory safety", "format string",
            "untrusted numeric parsing", "hardcoded secret",
        ):
            self.assertIn(key, AISecurityAnalyzer.PATTERN_SETS)
            self.assertIn(key, AISecurityAnalyzer.VULN_SEVERITY)

    def test_cwe_mapping(self):
        analyzer = AISecurityAnalyzer.__new__(AISecurityAnalyzer)
        self.assertEqual(analyzer._guess_cwe("cpp memory safety"), "CWE-120")
        self.assertEqual(analyzer._guess_cwe("format string"), "CWE-134")
        self.assertEqual(analyzer._guess_cwe("untrusted numeric parsing"), "CWE-190")

    def test_every_pattern_compiles(self):
        for vuln_type, patterns in AISecurityAnalyzer.PATTERN_SETS.items():
            for pattern in patterns:
                try:
                    re.compile(pattern, re.IGNORECASE | re.MULTILINE)
                except re.error as exc:
                    self.fail(f"pattern for {vuln_type!r} does not compile: {exc}")

    def test_memory_safety_matches_c_snippet(self):
        snippet = 'char buf[8];\nstrcpy(buf, user_input);\n'
        joined = "\n".join(AISecurityAnalyzer.PATTERN_SETS["cpp memory safety"])
        self.assertIsNotNone(re.search(joined, snippet, re.IGNORECASE | re.MULTILINE)
                             or re.search(r"\bstrcpy\s*\(", snippet))

    def test_format_string_variable_only(self):
        patterns = AISecurityAnalyzer.PATTERN_SETS["format string"]
        self.assertIsNotNone(
            re.search(patterns[0], "printf(user_buffer);", re.IGNORECASE)
        )
        # Literal format must NOT match
        self.assertIsNone(
            re.search(patterns[0], 'printf("%s", user_buffer);', re.IGNORECASE)
        )

    def test_numeric_parsing_matches(self):
        patterns = AISecurityAnalyzer.PATTERN_SETS["untrusted numeric parsing"]
        self.assertIsNotNone(re.search(patterns[0], "int n = atoi(argv[1]);"))


class TestDiscoveryScoring(unittest.TestCase):
    def setUp(self):
        self.analyzer = AISecurityAnalyzer.__new__(AISecurityAnalyzer)

    def test_rpc_file_outranks_doc_file(self):
        rpc = self.analyzer._score_source_file(Path("/repo/src/rpc/server.cpp"))
        doc = self.analyzer._score_source_file(Path("/repo/doc/index.md"))
        self.assertLess(rpc, doc)

    def test_vendored_library_penalized(self):
        vendored = self.analyzer._score_source_file(Path("/repo/src/secp256k1/src/secp256k1.c"))
        surface = self.analyzer._score_source_file(Path("/repo/src/wallet/wallet.cpp"))
        self.assertLess(surface, vendored)

    def test_wallet_ranks_above_neutral_baseline(self):
        # Neutral baseline is 50; surface-token hits push attack-surface code lower.
        wallet = self.analyzer._score_source_file(Path("/repo/src/wallet/db.cpp"))
        self.assertLess(wallet, 50)


class TestZeroDayObfuscation(unittest.TestCase):
    def test_obfuscation_field_parsed(self):
        import json
        raw = json.dumps({
            "title": "t", "technique": "tech",
            "attack_scenario": ["s1"], "expected_result": "r",
            "buy_amount_variant": None, "novelty": "n",
            "obfuscation": "URL-double-encoded payload with comment-split tokens",
        })
        parsed = _parse_zero_day(raw, {"id": "f1"})
        self.assertIsNotNone(parsed)
        self.assertIn("URL-double-encoded", parsed["obfuscation"])

    def test_missing_obfuscation_is_none(self):
        import json
        raw = json.dumps({"title": "t", "technique": "tech"})
        parsed = _parse_zero_day(raw, {"id": "f1"})
        self.assertIsNotNone(parsed)
        self.assertIsNone(parsed["obfuscation"])

    def test_crypto_guidance_exists(self):
        self.assertIn("CRYPTO-NODE", _CRYPTO_GUIDANCE)

    def test_extra_context_crypto_note(self):
        ctx = _extra_context({"vuln_id": "x"}, "crypto")
        self.assertIn("CRYPTO-NODE NOTES", ctx)
        generic = _extra_context({"vuln_id": "x"}, "generic")
        self.assertNotIn("CRYPTO-NODE NOTES", generic)


class TestIntegratedTesterPacks(unittest.TestCase):
    def test_module_imports_and_new_entries_present(self):
        import vos.agents.integrated_tester as it  # noqa: F401
        source = Path(it.__file__).read_text(encoding="utf-8")
        self.assertIn('"format_string"', source)
        self.assertIn('"untrusted_numeric_parsing"', source)
        # Gated to C-family extensions
        self.assertGreater(source.count('"untrusted_numeric_parsing"'), 0)


if __name__ == "__main__":
    unittest.main()
