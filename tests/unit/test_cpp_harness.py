"""C++ PoC harness runner: real g++ compile+run, sanitizer verdicts."""

import asyncio
import unittest
from unittest import mock

from vos.agents import cpp_harness

CONFIRM_MARKER_HARNESS = r"""
#include <cstdio>
#include <string>
int main() {
    std::string benign = "hello";
    std::printf("VOS_POC_SANITY_OK benign=%s\n", benign.c_str());
    std::string hostile(2000000, 'A');
    if (hostile.size() > 1000000) {
        std::printf("VOS_POC_CONFIRMED hostile input caused the harmful effect\n");
        return 0;
    }
    std::printf("VOS_POC_NOT_EXPLOITABLE all inputs handled\n");
    return 0;
}
"""

DISMISS_HARNESS = r"""
#include <cstdio>
#include <cstring>
int main() {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%s", "short");
    std::printf("VOS_POC_SANITY_OK bounded=%s\n", buf);
    std::printf("VOS_POC_NOT_EXPLOITABLE length-bounded copy rejected oversized input\n");
    return 0;
}
"""

OVERFLOW_HARNESS = r"""
#include <cstring>
int main() {
    char buf[8];
    const char* evil = "AAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    std::strcpy(buf, evil);  // stack-buffer-overflow — ASan must catch this
    return 0;
}
"""

BROKEN_HARNESS = "this is not valid c++ !!!"


class TestCppHarness(unittest.TestCase):
    def _run(self, source, **kwargs):
        return asyncio.run(cpp_harness.run_cpp_harness(source, **kwargs))

    @unittest.skipUnless(cpp_harness.has_cpp_toolchain(), "g++ not available")
    def test_confirmed_marker(self):
        result = self._run(CONFIRM_MARKER_HARNESS)
        self.assertIsNone(result["error"], result.get("error"))
        self.assertIsNone(result["build_error"], result.get("build_error"))
        self.assertTrue(result["confirmed"])
        self.assertFalse(result["dismissed"])
        self.assertFalse(result["sanitizer_crash"])
        self.assertTrue(any("VOS_POC_CONFIRMED" in m for m in result["markers"]))

    @unittest.skipUnless(cpp_harness.has_cpp_toolchain(), "g++ not available")
    def test_dismissed_marker(self):
        result = self._run(DISMISS_HARNESS)
        self.assertIsNone(result["build_error"], result.get("build_error"))
        self.assertTrue(result["dismissed"])
        self.assertFalse(result["confirmed"])

    @unittest.skipUnless(cpp_harness.has_cpp_toolchain(), "g++ not available")
    def test_asan_overflow_is_confirmed(self):
        result = self._run(OVERFLOW_HARNESS)
        self.assertIsNone(result["build_error"], result.get("build_error"))
        self.assertTrue(
            result["sanitizer_crash"],
            f"ASan should catch the overflow; output: {result['output'][:400]}",
        )
        self.assertIsNotNone(result["sanitizer_summary"])

    @unittest.skipUnless(cpp_harness.has_cpp_toolchain(), "g++ not available")
    def test_build_failure_is_reported_not_raised(self):
        result = self._run(BROKEN_HARNESS)
        self.assertIsNotNone(result["build_error"])
        self.assertFalse(result["confirmed"])
        self.assertFalse(result["dismissed"])

    def test_empty_source_graceful(self):
        result = self._run("   ")
        self.assertIsNotNone(result["error"])

    def test_no_toolchain_graceful(self):
        with mock.patch.object(cpp_harness.shutil, "which", return_value=None):
            result = self._run(CONFIRM_MARKER_HARNESS)
        self.assertIn("toolchain", result["error"] or "")

    def test_marker_parser(self):
        parsed = cpp_harness._parse_output(
            "noise\nVOS_POC_SANITY_OK x\nVOS_POC_CONFIRMED boom\n"
        )
        self.assertTrue(parsed["confirmed"])
        self.assertFalse(parsed["dismissed"])
        self.assertEqual(len(parsed["markers"]), 2)


if __name__ == "__main__":
    unittest.main()
