"""C/C++ brace-matched function extraction — firo addrman/bignum regressions.

The old regex backward-scan had no C++ patterns and extracted the WRONG
neighboring function for matches inside template methods (live: addrman.h
Unserialize finding got the Serialize body; bignum.h finding got the
phexdigit table). These lock the brace-matched extractor in.
"""

import types
import unittest

from vos.agents.ai_security_analyzer import (
    AISecurityAnalyzer,
    _extract_cxx_function,
)

FIRO_ADDRMAN_SNIPPET = """\
        template<typename Stream>
        void Unserialize(Stream& s_)
        {
            LOCK(cs);

            Clear();

            uint8_t format_u8;
            s_ >> format_u8;
            Format format = static_cast<Format>(format_u8);

            static constexpr Format maximum_supported_format = Format::V3_BIP155;
            if (format > maximum_supported_format) {
                throw std::ios_base::failure(strprintf(
                    "Unsupported serialization format");
            }
        }
"""

FIRO_BIGNUM_SNIPPET = """\
        template<typename Stream>
        void Unserialize(Stream& s)
        {
            std::vector<unsigned char> vch;
            ::Unserialize(s, vch);
            setvch(vch);
        }
"""


class TestCxxExtraction(unittest.TestCase):
    def test_addrman_unserialize_extracts_real_body(self):
        lines = FIRO_ADDRMAN_SNIPPET.split("\n")
        idx = next(i for i, l in enumerate(lines) if "void Unserialize" in l)
        out = _extract_cxx_function(lines, idx)
        self.assertIsNotNone(out)
        self.assertTrue(
            out.lstrip().startswith("template<typename Stream>"), out[:80]
        )
        self.assertIn("LOCK(cs);", out)
        self.assertIn("maximum_supported_format", out)
        self.assertIn("Unsupported serialization format", out)
        self.assertTrue(out.rstrip().endswith("}"))

    def test_bignum_unserialize_extracts_real_body(self):
        lines = FIRO_BIGNUM_SNIPPET.split("\n")
        idx = next(i for i, l in enumerate(lines) if "void Unserialize" in l)
        out = _extract_cxx_function(lines, idx)
        self.assertIsNotNone(out)
        self.assertIn("std::vector<unsigned char> vch;", out)
        self.assertIn("::Unserialize(s, vch);", out)
        self.assertIn("setvch(vch);", out)
        self.assertNotIn("phexdigit", out)  # not the neighboring table

    def test_declaration_only_returns_none(self):
        # Pure declarations (class bodies) have no body to extract.
        lines = "        base_blob<BITS> ArithToUint(const base_uint<BITS>& a) const;\n".split("\n")
        self.assertIsNone(_extract_cxx_function(lines, 0))

    def test_control_statement_match_extracts_enclosing_function(self):
        lines = [
            "int f() {",
            "    if (x) {",
            "        y = call(1);",
            "    }",
            "}",
        ]
        out = _extract_cxx_function(lines, 2)
        self.assertIsNotNone(out)
        self.assertIn("int f() {", out)
        self.assertTrue(out.rstrip().endswith("}"))

    def test_javascript_still_works(self):
        lines = [
            "function handle(req) {",
            "  db.query(req.body.q);",
            "}",
        ]
        out = _extract_cxx_function(lines, 1)
        self.assertIsNotNone(out)
        self.assertIn("db.query", out)

    def test_python_falls_back_to_generic_extractor(self):
        # No braces in Python => C++ extractor returns None and the
        # analyzer's regex path (def ...) takes over.
        analyzer = AISecurityAnalyzer.__new__(AISecurityAnalyzer)
        code = "def get_user(uid):\n    return db.query('SELECT ' + uid)\n"
        chunk = types.SimpleNamespace(code=code, start_line=1)
        out = analyzer._extract_function_from_chunk(chunk, 2)
        self.assertIn("def get_user", out)

    def test_method_extraction_via_chunk(self):
        analyzer = AISecurityAnalyzer.__new__(AISecurityAnalyzer)
        code = "class CAddrMan {\n" + FIRO_ADDRMAN_SNIPPET + "\n};\n"
        chunk = types.SimpleNamespace(code=code, start_line=1)
        match_line = 1 + next(
            i for i, l in enumerate(code.split("\n")) if "void Unserialize" in l
        )
        out = analyzer._extract_function_from_chunk(chunk, match_line)
        self.assertIn("LOCK(cs);", out)
        self.assertTrue(out.lstrip().startswith("template<typename Stream>"))


if __name__ == "__main__":
    unittest.main()
