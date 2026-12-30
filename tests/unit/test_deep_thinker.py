"""Deep-thinker: four-pass trace parsing, EV ranking, batch resilience."""

import asyncio
import json
import unittest

from vos.agents import deep_thinker as dt
from vos.llm.base import LLMResponse

FAKE_JSON = json.dumps({
    "hypotheses": ["h1", "h2"],
    "evidence": ["e1"],
    "critique": "c1",
    "verdict": {
        "verdict": "exploitable",
        "severity": "high",
        "confidence": 0.9,
        "exploitability": 0.8,
        "action": "exploit",
        "reasoning": "r",
    },
})


class _FakeLLM:
    def __init__(self, content=FAKE_JSON):
        self.content = content
        self.calls = 0

    async def generate(self, prompt, system_prompt=None, max_tokens=None,
                       temperature=0.7, **kwargs):
        self.calls += 1
        return LLMResponse(
            content=self.content, model="fake", provider="fake", tokens_used=10
        )


class _BoomLLM:
    async def generate(self, *args, **kwargs):
        raise RuntimeError("provider down")


class TestTraceParsing(unittest.TestCase):
    def test_full_trace(self):
        trace = dt._parse_trace(FAKE_JSON, {"id": "f1", "vuln_id": "sqli"})
        self.assertIsNotNone(trace)
        self.assertEqual(trace["finding_id"], "f1")
        self.assertEqual(trace["verdict"]["verdict"], "exploitable")
        self.assertEqual(trace["verdict"]["action"], "exploit")
        self.assertEqual(len(trace["passes"]["hypotheses"]), 2)
        self.assertEqual(trace["source"], "deep_think")

    def test_fenced_json_is_accepted(self):
        trace = dt._parse_trace(f"```json\n{FAKE_JSON}\n```", {"id": "f2"})
        self.assertIsNotNone(trace)

    def test_garbage_returns_none(self):
        self.assertIsNone(dt._parse_trace("not json at all", {"id": "x"}))
        self.assertIsNone(dt._parse_trace("", {"id": "x"}))

    def test_invalid_verdict_normalized(self):
        raw = json.dumps({
            "hypotheses": [], "evidence": [], "critique": "",
            "verdict": {"verdict": "BOGUS", "confidence": 5.0,
                        "exploitability": -1, "action": "launch_missiles"},
        })
        trace = dt._parse_trace(raw, {"id": "x", "severity": "high"})
        self.assertIn(trace["verdict"]["verdict"], dt._VALID_VERDICTS)
        self.assertLessEqual(trace["verdict"]["confidence"], 1.0)
        self.assertGreaterEqual(trace["verdict"]["exploitability"], 0.0)
        self.assertIn(trace["verdict"]["action"], dt._VALID_ACTIONS)

    def test_missing_verdict_block_infers_from_text(self):
        raw = json.dumps({"hypotheses": [], "evidence": [], "critique": "",
                          "verdict": "this looks not_exploitable to me"})
        trace = dt._parse_trace(raw, {"id": "x"})
        self.assertIsNotNone(trace)
        self.assertIn(trace["verdict"]["verdict"], dt._VALID_VERDICTS)


class TestExpectedValue(unittest.TestCase):
    def test_ranking_prefers_high_ev(self):
        a = {"id": "a", "severity": "critical", "deep_think": {"verdict": {
            "verdict": "exploitable", "confidence": 0.9,
            "exploitability": 0.9, "severity": "critical"}}}
        b = {"id": "b", "severity": "low", "deep_think": {"verdict": {
            "verdict": "not_exploitable", "confidence": 0.9,
            "exploitability": 0.9, "severity": "low"}}}
        ranked = dt.rank_by_expected_value([b, a])
        self.assertEqual(ranked[0]["id"], "a")

    def test_ev_falls_back_to_hypothesis_then_severity(self):
        plain_high = {"id": "h", "severity": "high"}
        plain_low = {"id": "l", "severity": "low"}
        with_hyp = {"id": "w", "severity": "medium", "exploit_hypothesis": {
            "verdict": "exploitable", "confidence": 1.0}}
        ranked = dt.rank_by_expected_value([plain_low, plain_high, with_hyp])
        self.assertGreater(dt.expected_value(plain_high), dt.expected_value(plain_low))
        self.assertGreater(dt.expected_value(with_hyp), dt.expected_value(plain_low))

    def test_rank_never_raises_on_junk(self):
        self.assertEqual(len(dt.rank_by_expected_value([None, "junk", {}])), 3)

    def test_tooling_paths_demoted(self):
        # qa/contrib/CI "injection" hits are legitimate tool behavior — they
        # must never outrank product-code findings of equal severity.
        qa = {"id": "q", "severity": "critical", "file_path": "/repo/qa/rpc-tests/x.py"}
        src = {"id": "s", "severity": "critical", "file_path": "/repo/src/rpc/misc.cpp"}
        self.assertLess(dt.expected_value(qa), dt.expected_value(src))
        # Even a deep-think "exploitable" verdict in tooling stays demoted.
        verdict = {"verdict": {"verdict": "exploitable", "confidence": 0.9,
                               "exploitability": 0.9, "severity": "critical"}}
        qa["deep_think"] = verdict
        src["deep_think"] = verdict
        self.assertLess(dt.expected_value(qa), dt.expected_value(src))
        ranked = dt.rank_by_expected_value([qa, src])
        self.assertEqual(ranked[0]["id"], "s")


class TestDeepThinkCalls(unittest.TestCase):
    def test_deep_think_single(self):
        llm = _FakeLLM()
        trace = asyncio.run(dt.deep_think(
            {"id": "f1", "vuln_id": "sqli", "vulnerable_code": "q = 'SELECT ' + x"},
            "/tmp", llm=llm,
        ))
        self.assertEqual(llm.calls, 1)
        self.assertIsNotNone(trace)
        self.assertEqual(trace["verdict"]["verdict"], "exploitable")

    def test_batch_survives_provider_failure(self):
        traces, summary = asyncio.run(dt.deep_think_batch(
            [{"id": "f1"}, {"id": "f2"}], "/tmp", llm=_BoomLLM()
        ))
        self.assertEqual(traces, [])
        self.assertEqual(summary["attempted"], 2)
        self.assertEqual(summary["reasoned"], 0)

    def test_batch_mixed_results(self):
        class FlakyLLM:
            def __init__(self):
                self.n = 0

            async def generate(self, prompt, **kwargs):
                self.n += 1
                if self.n == 1:
                    raise RuntimeError("flaky")
                return LLMResponse(content=FAKE_JSON, model="f",
                                   provider="f", tokens_used=1)

        traces, summary = asyncio.run(dt.deep_think_batch(
            [{"id": "a", "severity": "high"}, {"id": "b", "severity": "high"}],
            "/tmp", llm=FlakyLLM(),
        ))
        self.assertEqual(len(traces), 1)
        self.assertEqual(summary["reasoned"], 1)

    def test_kb_context_includes_research_and_ml(self):
        finding = {
            "id": "f", "vuln_id": "x",
            "kb_match": {"name": "KB Thing", "cwe": "CWE-89"},
            "related_cves": ["CVE-2020-1"],
            "ml_assessment": {"severity": "high"},
            "research": {"poc_refs": [{"title": "poc", "url": "https://github.com/a/b"}]},
        }
        ctx = dt._kb_context(finding)
        self.assertIn("KB Thing", ctx)
        self.assertIn("CVE-2020-1", ctx)
        self.assertIn("github.com/a/b", ctx)


if __name__ == "__main__":
    unittest.main()
