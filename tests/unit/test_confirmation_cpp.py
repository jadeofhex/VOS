"""C++ confirmation loop: fidelity gate -> compile -> execute -> verdict.

Regression fixtures include the real stub-artifact pattern observed live
against firo's addrman.h: an LLM-fabricated "simplified" struct whose
overflow was wrongly confirmed before the fidelity gate existed.
"""

import asyncio
import tempfile
import unittest
from unittest import mock

from vos.agents import confirmation_agent as ca
from vos.agents.cpp_harness import has_cpp_toolchain
from vos.llm.base import LLMResponse

# Target code the finding provides — a faithful harness must embed it.
TARGET_CODE = (
    "void count_unbounded(char* dest, const char* src) {\n"
    "    std::strcpy(dest, src);\n"
    "}\n"
)

HARNESS_OK = r"""
#include <cstdio>
#include <cstring>
// Target function embedded verbatim:
void count_unbounded(char* dest, const char* src) {
    std::strcpy(dest, src);
}
int main() {
    char small[8];
    std::strcpy(small, "ok");
    std::printf("VOS_POC_SANITY_OK small=%s\n", small);
    std::printf("VOS_POC_CONFIRMED unbounded copy demonstrated\n");
    return 0;
}
"""

# The real addrman.h code the finding pointed at (format-validated, bounded).
REAL_ADDRMAN_LINES = (
    "template<typename Stream>\n"
    "void Unserialize(Stream& s_) {\n"
    "    LOCK(cs);\n"
    "    Clear();\n"
    "    uint8_t format_u8;\n"
    "    s_ >> format_u8;\n"
    "}"
)

# The fabricated stand-in the LLM produced live instead (gate must reject).
FABRICATED_HARNESS = r"""
#include <cstdio>
#include <cstring>
// STUB: simplified stand-in (fabricated — NOT the target's code)
struct Fake {
    char ip[16];
    void Unserialize(struct FakeStream& s);
};
int main() {
    std::printf("VOS_POC_CONFIRMED fabricated overflow\n");
    return 0;
}
"""

OVERFLOW_TARGET = (
    "void unsafe_copy(char* buf, const char* evil) {\n"
    "    std::strcpy(buf, evil);\n"
    "}\n"
)
OVERFLOW_HARNESS = r"""
#include <cstring>
#include <cstdio>
void unsafe_copy(char* buf, const char* evil) {
    std::strcpy(buf, evil);
}
int main() {
    char buf[8];
    unsafe_copy(buf, "AAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    std::printf("VOS_POC_CONFIRMED should-not-reach\n");
    return 0;
}
"""

BROKEN_TARGET = "void broken_fn() { syntax here !!! }\n"
BROKEN_HARNESS = BROKEN_TARGET + "\nint main() { broken_fn(); }\n"

FENCED_HARNESS = "```cpp\n" + HARNESS_OK + "\n```"


class _FakeLLM:
    def __init__(self, content):
        self.content = content

    async def generate(self, prompt, system_prompt=None, max_tokens=None,
                       temperature=0.7, **kwargs):
        return LLMResponse(content=self.content, model="fake",
                           provider="fake", tokens_used=5)


class _BoomLLM:
    async def generate(self, *args, **kwargs):
        raise RuntimeError("provider down")


def _lead(**overrides):
    lead = {
        "id": "lead_cpp_1",
        "vuln_id": "unsafe_deserialization",
        "severity": "high",
        "file_path": "/repo/src/addrman.h",
        "line_number": 398,
        "function_name": "Unserialize",
        "vulnerable_code": TARGET_CODE,
        "full_function": TARGET_CODE,
        "why_vulnerable": "unbounded copy",
        "cpp_harness_source": HARNESS_OK,
    }
    lead.update(overrides)
    return lead


class TestFidelityGate(unittest.TestCase):
    def test_fabricated_harness_rejected(self):
        lead = _lead(
            vulnerable_code=REAL_ADDRMAN_LINES,
            full_function=REAL_ADDRMAN_LINES,
            cpp_harness_source=FABRICATED_HARNESS,
        )
        ok, detail = ca.harness_embeds_target(lead, FABRICATED_HARNESS)
        self.assertFalse(ok)
        self.assertIn("0/", detail)

    def test_faithful_harness_accepted(self):
        ok, detail = ca.harness_embeds_target(_lead(), HARNESS_OK)
        self.assertTrue(ok, detail)
        self.assertIn("100%", detail)

    def test_full_function_anchor_wins_over_signature_line(self):
        # vulnerable_code is a lone signature line shared by real AND
        # fabricated harnesses; full_function (real body) must anchor.
        lead = _lead(
            vulnerable_code="void Unserialize(Stream& s)",
            full_function=(
                "std::vector<unsigned char> vch;\n"
                "::Unserialize(s, vch);\n"
                "setvch(vch);\n"
            ),
            cpp_harness_source=(
                'void Unserialize(Stream& s) { }\n'
                'int main(){ std::printf("VOS_POC_CONFIRMED x"); }'
            ),
        )
        ok, detail = ca.harness_embeds_target(lead, lead["cpp_harness_source"])
        self.assertFalse(ok)
        self.assertIn("full_function", detail)
        self.assertIn("0/3", detail)

    def test_missing_target_code_rejected(self):
        ok, detail = ca.harness_embeds_target(
            {"vulnerable_code": "", "full_function": ""}, "int main() {}"
        )
        self.assertFalse(ok)
        self.assertIn("no target code", detail)

    def test_gate_never_raises_on_junk(self):
        ok, _ = ca.harness_embeds_target(None, None)  # type: ignore[arg-type]
        self.assertFalse(ok)


class TestLeadSelection(unittest.TestCase):
    def test_cpp_lead_matches_harness(self):
        self.assertEqual(
            ca.harness_for_lead(_lead(), tempfile.mkdtemp()),
            "cpp_standalone_harness",
        )

    def test_lead_without_cpp_source_falls_through(self):
        from pathlib import Path

        lead = _lead(cpp_harness_source=None)
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(ca.harness_for_lead(lead, Path(tmp)))

    def test_select_includes_cpp_leads(self):
        with tempfile.TemporaryDirectory() as tmp:
            selected = ca.select_leads_for_confirmation([_lead()], tmp, max_confirmations=3)
        self.assertEqual(len(selected), 1)

    def test_select_skips_confirmed_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            selected = ca.select_leads_for_confirmation([_lead(status="confirmed")], tmp)
        self.assertEqual(selected, [])


@unittest.skipUnless(has_cpp_toolchain(), "g++ not available")
class TestConfirmLeadCpp(unittest.TestCase):
    def test_artifact_rejected_before_execution(self):
        lead = _lead(
            vulnerable_code=REAL_ADDRMAN_LINES,
            full_function=REAL_ADDRMAN_LINES,
            cpp_harness_source=FABRICATED_HARNESS,
        )
        with tempfile.TemporaryDirectory() as tmp:
            verdict = asyncio.run(ca.confirm_lead(lead, tmp, timeout=60))
        self.assertEqual(verdict["status"], ca.STATUS_UNTESTED)
        self.assertIn("stub artifact", verdict["reason"])
        self.assertEqual(verdict["evidence"], [])  # never ran => no evidence

    def test_confirmed_marker_from_faithful_harness(self):
        with tempfile.TemporaryDirectory() as tmp:
            verdict = asyncio.run(ca.confirm_lead(_lead(), tmp, timeout=120))
        self.assertEqual(verdict["status"], ca.STATUS_CONFIRMED)
        self.assertEqual(verdict["harness"], "cpp_standalone_harness")
        self.assertTrue(any("CONFIRMED" in e for e in verdict["evidence"]))
        self.assertIn("fidelity", verdict)

    def test_sanitizer_crash_confirms(self):
        lead = _lead(
            vulnerable_code=OVERFLOW_TARGET,
            full_function=OVERFLOW_TARGET,
            cpp_harness_source=OVERFLOW_HARNESS,
        )
        with tempfile.TemporaryDirectory() as tmp:
            verdict = asyncio.run(ca.confirm_lead(lead, tmp, timeout=120))
        self.assertEqual(verdict["status"], ca.STATUS_CONFIRMED)
        self.assertTrue(any("sanitizer" in e for e in verdict["evidence"]))

    def test_build_failure_is_untested(self):
        lead = _lead(
            vulnerable_code=BROKEN_TARGET,
            full_function=BROKEN_TARGET,
            cpp_harness_source=BROKEN_HARNESS,
        )
        with tempfile.TemporaryDirectory() as tmp:
            verdict = asyncio.run(ca.confirm_lead(lead, tmp, timeout=120))
        self.assertEqual(verdict["status"], ca.STATUS_UNTESTED)
        self.assertIn("build failed", verdict["reason"])


class TestGenerateCppHarness(unittest.TestCase):
    def test_fenced_response_is_cleaned(self):
        source = asyncio.run(
            ca.generate_cpp_harness(
                _lead(cpp_harness_source=None), "/repo", llm=_FakeLLM(FENCED_HARNESS)
            )
        )
        self.assertIsNotNone(source)
        self.assertIn("int main", source)
        self.assertFalse(source.startswith("```"))

    def test_stub_incomplete_decline_honored(self):
        source = asyncio.run(
            ca.generate_cpp_harness(
                _lead(cpp_harness_source=None),
                "/repo",
                llm=_FakeLLM("// STUB_INCOMPLETE: missing CAddrMan internals"),
            )
        )
        self.assertIsNone(source)

    def test_prose_response_rejected(self):
        source = asyncio.run(
            ca.generate_cpp_harness(
                _lead(cpp_harness_source=None), "/repo", llm=_FakeLLM("sorry, prose")
            )
        )
        self.assertIsNone(source)

    def test_provider_failure_is_graceful(self):
        source = asyncio.run(
            ca.generate_cpp_harness(
                _lead(cpp_harness_source=None), "/repo", llm=_BoomLLM()
            )
        )
        self.assertIsNone(source)

    def test_no_toolchain_short_circuits(self):
        with mock.patch.object(ca, "has_cpp_toolchain", return_value=False):
            source = asyncio.run(
                ca.generate_cpp_harness(
                    _lead(cpp_harness_source=None), "/repo", llm=_FakeLLM(HARNESS_OK)
                )
            )
        self.assertIsNone(source)


if __name__ == "__main__":
    unittest.main()
