"""Unit tests for the false-positive confirmor agent.

Covers the debate bookkeeping that a runtime report once got wrong:
severity-change detection, counter accounting, false-positive exclusion,
and the heuristic fallback when the LLM is unavailable/failing.
"""

import asyncio
import json

import pytest

from vos.agents.fp_confirmor import review_draft_report, _heuristic_review


class _StubResponse:
    def __init__(self, content: str):
        self.content = content


class _StubLLM:
    """Returns a fixed arbiter-style JSON payload for every turn."""

    def __init__(self, severity: str = "high", is_fp: bool = False):
        self.severity = severity
        self.is_fp = is_fp

    async def generate(self, prompt, system_prompt=None, temperature=0.7, **kw):
        payload = {
            # arbiter fields
            "is_false_positive": self.is_fp,
            "confirmed_severity": self.severity,
            "impact_assessment": "stub impact",
            "what_it_affects": "stub affects",
            "poc_missed": ["stub missed check"],
            "confidence": 0.9,
            "reasoning": "stub arbiter reasoning",
            # defender fields
            "defense": "stub defense",
            "evidence_cited": ["stub fact"],
            "impact_demonstrated": "stub",
            "severity_justification": "stub",
            "concessions": [],
            # prosecutor fields
            "impact_actually_demonstrated": "stub",
            "what_it_really_affects": "stub",
            "severity_challenge": "stub",
            "weakest_evidence": "stub",
            "fp_arguments": [],
            "safe_system_would_look_like": "stub",
        }
        return _StubResponse(json.dumps(payload))


class _BrokenLLM:
    async def generate(self, *a, **kw):
        raise RuntimeError("provider down")


FINDINGS = [
    {
        "id": "FIND-A",
        "vuln_id": "sql_injection",
        "severity": "critical",
        "file_path": "/repo/routes/login.ts",
        "line_number": 34,
        "exploitation_evidence": ["HTTP 200 returned an authentication token"],
    },
    {
        "id": "FIND-B",
        "vuln_id": "sql_injection",
        "severity": "high",
        "file_path": "/repo/routes/search.ts",
        "line_number": 23,
        "exploitation_evidence": ["SQL error in response"],
    },
]


def test_llm_debate_counts_and_severity_change():
    reviews, summary = asyncio.run(
        review_draft_report(FINDINGS, repo_path="/repo", llm=_StubLLM("high"))
    )
    assert summary["reviewed"] == 2
    assert summary["llm_debates"] == 2
    assert summary["heuristic_fallbacks"] == 0
    by_id = {r["finding_id"]: r for r in reviews}
    # critical -> high must be flagged as a severity change
    assert by_id["FIND-A"]["review_mode"] == "llm_debate"
    assert by_id["FIND-A"]["severity_changed"] is True
    assert by_id["FIND-A"]["confirmed_severity"] == "high"
    # high -> high is not a change
    assert by_id["FIND-B"]["severity_changed"] is False
    assert summary["severity_adjusted"] == 1
    assert summary["maintained"] == 1


def test_false_positive_excluded():
    reviews, summary = asyncio.run(
        review_draft_report(FINDINGS, repo_path="/repo", llm=_StubLLM("high", is_fp=True))
    )
    assert summary["false_positives"] == 2
    assert all(r["is_false_positive"] for r in reviews)
    assert summary["severity_adjusted"] == 0


def test_broken_llm_falls_back_to_heuristic():
    reviews, summary = asyncio.run(
        review_draft_report(FINDINGS, repo_path="/repo", llm=_BrokenLLM())
    )
    assert summary["reviewed"] == 2
    assert summary["llm_debates"] == 0
    assert summary["heuristic_fallbacks"] == 2
    assert all(r["review_mode"] == "heuristic" for r in reviews)
    # dynamic evidence present -> heuristic keeps findings confirmed
    assert all(r["is_false_positive"] is False for r in reviews)
    assert all(r["severity_changed"] is False for r in reviews)


def test_heuristic_flags_evidenceless_vendor_finding():
    finding = {
        "id": "FIND-C",
        "vuln_id": "xss",
        "severity": "high",
        "file_path": "/repo/frontend/src/assets/private/lib.min.js",
        "line_number": 12,
    }
    verdict = _heuristic_review(finding)
    assert verdict["is_false_positive"] is True


def test_empty_findings():
    reviews, summary = asyncio.run(
        review_draft_report([], repo_path="/repo", llm=_StubLLM())
    )
    assert reviews == []
    assert summary["reviewed"] == 0