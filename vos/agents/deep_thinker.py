"""Deep-thinking layer: structured multi-pass reasoning with persisted traces.

One LLM call per finding runs a four-pass protocol —
**hypothesize → gather evidence → adversarial critique → verdict** — and
returns a structured trace. The engine persists traces on the engagement
state, ranks findings by expected value (impact × confidence ×
exploitability × verdict), and feeds verdicts into exploit development and
zero-day crafting. This is the decision-making core: every lead gets a
hostile re-read before the engine spends effort exploiting it.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from pathlib import Path
from typing import Any, Optional

from vos.llm.compress import compact_code

logger = logging.getLogger(__name__)

DEEP_THINK_SYSTEM = (
    "You are VOS's deep-reasoning core: a rigorous, adversarial security "
    "research analyst. You think in structured passes, never hand-wave, and "
    "you argue against your own conclusions before committing to them. You "
    "respond with ONLY a valid JSON object — no prose, no code fences."
)

_DEEP_THINK_PROMPT = """\
Perform a FOUR-PASS deep analysis of this candidate vulnerability.

PASS 1 — HYPOTHESIZE: enumerate every concrete way this code could be
exploited (attacker-controlled inputs, tainted data paths, dangerous
primitives, logic flaws).
PASS 2 — EVIDENCE: list the code and knowledge-base facts that support or
refute each hypothesis. Reference concrete identifiers, not prose.
PASS 3 — CRITIQUE: argue the strongest FALSE-POSITIVE case — sanitizers,
framework protections, dead code, type constraints, unreachable paths.
Be genuinely hostile to your own hypotheses.
PASS 4 — VERDICT: decide with calibrated confidence and an action.

TARGET: {repo_name} ({ecosystem})
FINDING: {vuln_name} ({vuln_id})   CWE: {cwe}
LOCATION: {file_path}:{line_number}   FUNCTION: {function_name}
SEVERITY (static analyst): {severity}

VULNERABLE CODE:
```{language}
{vulnerable_code}
```

FULL FUNCTION CONTEXT:
```{language}
{full_function}
```

KNOWLEDGE-BASED CONTEXT (local KB + ML + web research — verify, don't trust):
{kb_context}

PRIOR REASONING:
{prior_reasoning}

Respond with ONLY this JSON object:
{{
  "hypotheses": ["<concrete exploitation hypothesis>", "..."],
  "evidence": ["<code/KB fact supporting or refuting>", "..."],
  "critique": "<strongest false-positive argument>",
  "verdict": {{
    "verdict": "exploitable | not_exploitable | needs_dynamic_test",
    "severity": "critical | high | medium | low",
    "confidence": 0.0,
    "exploitability": 0.0,
    "action": "exploit | verify_dynamically | dismiss | monitor",
    "reasoning": "<final calibrated rationale>"
  }}
}}
"""

_IMPACT = {"critical": 4.0, "high": 3.0, "medium": 2.0, "low": 1.0, "info": 0.5}
_VERDICT_BONUS = {
    "exploitable": 1.0,
    "needs_dynamic_test": 0.7,
    "not_exploitable": 0.15,
}
_VALID_VERDICTS = ("exploitable", "not_exploitable", "needs_dynamic_test")
_VALID_ACTIONS = ("exploit", "verify_dynamically", "dismiss", "monitor")


def _kb_context(finding: dict) -> str:
    """Compact KB/ML/research context for one finding (per-function learning)."""
    parts: list[str] = []
    kb = finding.get("kb_match") or {}
    if kb:
        parts.append(
            f"KB MATCH: {kb.get('name', '?')} (CWE {kb.get('cwe', '?')}) — "
            "study how this class is exploited and adapt to THIS function"
        )
    related = finding.get("related_cves") or []
    if related:
        parts.append("RELATED CVEs: " + ", ".join(str(c) for c in related[:5]))
    similar = finding.get("similar_cves") or []
    if similar:
        parts.append("SIMILAR CVEs: " + ", ".join(str(s) for s in similar[:5]))
    ml = finding.get("ml_assessment") or {}
    if isinstance(ml, dict) and ml:
        parts.append(
            "LOCAL ML: "
            + ", ".join(f"{k}={v}" for k, v in list(ml.items())[:5])
        )
    research = finding.get("research") or {}
    refs = research.get("poc_refs") or []
    if refs:
        parts.append(
            "PUBLIC PoC INTELLIGENCE (verify relevance):\n"
            + "\n".join(
                f"- {r.get('title', '')} {r.get('url', '')}" for r in refs[:3]
            )
        )
    nvd = research.get("nvd") or {}
    if isinstance(nvd, dict) and nvd.get("description"):
        parts.append(f"NVD: {str(nvd['description'])[:400]}")
    return "\n".join(parts) if parts else "(no KB/ML/research context)"


_TOOLING_DEMOTION = 0.3


def expected_value(finding: dict) -> float:
    """Expected-value score: impact × confidence × exploitability × verdict.

    Uses the deep-think verdict when present, else the prior reasoning
    hypothesis, else severity alone. Findings in build tooling / QA / CI
    paths are demoted (their "injection" hits are legitimate tool
    behavior, not product attack surface). Higher = reason/exploit first.
    """
    dt = finding.get("deep_think") or {}
    verdict = (dt.get("verdict") or {}) if isinstance(dt, dict) else {}
    sev = str(verdict.get("severity") or finding.get("severity") or "medium").lower()
    impact = _IMPACT.get(sev, 2.0)
    vlabel = str(verdict.get("verdict") or "").lower()
    score: float
    if vlabel:
        try:
            conf = float(verdict.get("confidence", 0.5))
        except (TypeError, ValueError):
            conf = 0.5
        try:
            expl = float(verdict.get("exploitability", 0.5))
        except (TypeError, ValueError):
            expl = 0.5
        score = (
            impact
            * (0.4 + max(0.0, min(1.0, conf)))
            * (0.4 + max(0.0, min(1.0, expl)))
            * _VERDICT_BONUS.get(vlabel, 0.5)
        )
    else:
        hyp = finding.get("exploit_hypothesis") or {}
        if isinstance(hyp, dict) and hyp:
            try:
                conf = float(hyp.get("confidence", 0.5))
            except (TypeError, ValueError):
                conf = 0.5
            hver = str(hyp.get("verdict") or "").lower()
            score = (
                impact * (0.4 + max(0.0, min(1.0, conf)))
                * _VERDICT_BONUS.get(hver, 0.5)
            )
        else:
            score = impact
    try:
        from vos.agents.exploit_reasoning import _VENDOR_MARKERS

        path = str(finding.get("file_path", "")).lower()
        if any(marker in path for marker in _VENDOR_MARKERS):
            score *= _TOOLING_DEMOTION
    except Exception:
        pass
    return score


def rank_by_expected_value(findings: list[dict]) -> list[dict]:
    """Return findings ordered by expected value (descending). Never raises."""
    try:
        return sorted(findings, key=lambda f: -expected_value(f if isinstance(f, dict) else {}))
    except Exception:
        return list(findings)


def _parse_trace(text: str, finding: dict) -> Optional[dict]:
    """Parse the LLM JSON trace; normalize verdict fields; ground to finding."""
    if not text:
        return None
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start == -1 or end <= start:
        return None
    try:
        data = json.loads(cleaned[start : end + 1])
    except (ValueError, TypeError):
        logger.debug("[DEEP-THINK] response was not valid JSON; ignoring")
        return None
    if not isinstance(data, dict):
        return None

    def _str_list(key: str, cap: int) -> list[str]:
        val = data.get(key)
        if isinstance(val, list):
            return [str(v).strip()[:500] for v in val if str(v).strip()][:cap]
        if isinstance(val, str) and val.strip():
            return [val.strip()[:500]]
        return []

    raw_verdict = data.get("verdict")
    if not isinstance(raw_verdict, dict):
        raw_verdict = {}
    verdict = str(raw_verdict.get("verdict", "")).strip().lower()
    if verdict not in _VALID_VERDICTS:
        blob = cleaned.lower()
        if "not_exploitable" in blob or "not exploitable" in blob:
            verdict = "not_exploitable"
        elif "needs_dynamic_test" in blob or "needs dynamic" in blob:
            verdict = "needs_dynamic_test"
        elif "exploitable" in blob:
            verdict = "exploitable"
        else:
            verdict = "needs_dynamic_test"

    def _clamp01(value: Any, default: float) -> float:
        try:
            return max(0.0, min(1.0, float(value)))
        except (TypeError, ValueError):
            return default

    severity = str(raw_verdict.get("severity", "")).strip().lower()
    if severity not in _IMPACT:
        severity = str(finding.get("severity", "medium")).lower()
        if severity not in _IMPACT:
            severity = "medium"
    action = str(raw_verdict.get("action", "")).strip().lower()
    if action not in _VALID_ACTIONS:
        action = {
            "exploitable": "exploit",
            "needs_dynamic_test": "verify_dynamically",
            "not_exploitable": "dismiss",
        }.get(verdict, "monitor")

    return {
        "finding_id": finding.get("id"),
        "vuln_id": finding.get("vuln_id", ""),
        "passes": {
            "hypotheses": _str_list("hypotheses", 6),
            "evidence": _str_list("evidence", 8),
            "critique": str(data.get("critique", "")).strip()[:1200],
        },
        "verdict": {
            "verdict": verdict,
            "severity": severity,
            "confidence": _clamp01(raw_verdict.get("confidence"), 0.5),
            "exploitability": _clamp01(raw_verdict.get("exploitability"), 0.5),
            "action": action,
            "reasoning": str(raw_verdict.get("reasoning", "")).strip()[:1200],
        },
        "source": "deep_think",
    }


async def deep_think(
    finding: dict,
    repo_path: Path | str = ".",
    ecosystem: str = "generic",
    llm: Any = None,
    timeout: float = 180.0,
) -> Optional[dict]:
    """Run the four-pass protocol on one finding. Never raises."""
    try:
        if llm is None:
            from vos.llm.router import LLMRouter

            llm = LLMRouter()
        from vos.agents.exploit_reasoning import _language_for

        repo = Path(repo_path)
        language = _language_for(repo, finding)
        hyp = finding.get("exploit_hypothesis") or {}
        prior = ""
        if isinstance(hyp, dict):
            prior = str(hyp.get("reasoning") or "")
        if not prior:
            prior = str(finding.get("why_vulnerable") or "")
        prompt = _DEEP_THINK_PROMPT.format(
            repo_name=repo.name,
            ecosystem=ecosystem,
            vuln_name=finding.get("vuln_name") or finding.get("vuln_id") or "unknown",
            vuln_id=finding.get("vuln_id", "unknown"),
            cwe=finding.get("cwe", "N/A"),
            file_path=finding.get("file_path", "?"),
            line_number=finding.get("line_number", 0),
            function_name=finding.get("function_name", "?"),
            severity=finding.get("severity", "unknown"),
            language=language,
            vulnerable_code=compact_code(
                (finding.get("vulnerable_code") or "").strip(),
                max_chars=1200,
                strip_hash_comments=language in ("python", "ruby", "shell", "yaml"),
            ),
            full_function=compact_code(
                (finding.get("full_function") or "").strip(),
                max_chars=2400,
                strip_hash_comments=language in ("python", "ruby", "shell", "yaml"),
            ),
            kb_context=_kb_context(finding),
            prior_reasoning=prior[:1200] or "(none)",
        )
        response = await asyncio.wait_for(
            llm.generate(
                prompt,
                system_prompt=DEEP_THINK_SYSTEM,
                temperature=0.2,
                # The four-pass JSON trace is long; reasoning models burn
                # hidden-reasoning tokens first (4096 truncates to
                # content=null on NVIDIA qwen). Give visible output room.
                max_tokens=8192,
            ),
            timeout=timeout,
        )
        text = getattr(response, "content", None)
        if not isinstance(text, str):
            text = str(response or "")
        return _parse_trace(text, finding)
    except asyncio.TimeoutError:
        logger.warning(
            f"[DEEP-THINK] timed out after {timeout:.0f}s for {finding.get('vuln_id')}"
        )
        return None
    except Exception as exc:
        logger.warning(f"[DEEP-THINK] failed for {finding.get('vuln_id')}: {exc}")
        return None


async def deep_think_batch(
    findings: list[dict],
    repo_path: Path | str = ".",
    ecosystem: str = "generic",
    llm: Any = None,
    max_concurrent: int = 2,
    timeout: float = 180.0,
    max_findings: int = 12,
) -> tuple[list[dict], dict]:
    """Deep-think findings, highest expected value first. Never raises.

    ``max_findings`` mirrors the reasoning budget (EV-ranked): on large
    repos the highest-value leads get the four-pass treatment first.
    """
    summary: dict[str, Any] = {"attempted": len(findings), "reasoned": 0}
    if not findings:
        return [], summary
    ranked = rank_by_expected_value(list(findings))[:max(1, max_findings)]
    semaphore = asyncio.Semaphore(max(1, max_concurrent))

    async def _one(finding: dict) -> Optional[dict]:
        async with semaphore:
            return await deep_think(
                finding, repo_path, ecosystem=ecosystem, llm=llm, timeout=timeout
            )

    try:
        results = await asyncio.gather(*(_one(f) for f in ranked), return_exceptions=True)
    except Exception as exc:  # pragma: no cover - defensive
        summary["error"] = str(exc)
        logger.warning(f"[DEEP-THINK] batch failed: {exc}")
        return [], summary

    traces: list[dict] = []
    for result in results:
        if isinstance(result, Exception) or not isinstance(result, dict):
            continue
        traces.append(result)
    summary["reasoned"] = len(traces)
    actions: dict[str, int] = {}
    for trace in traces:
        action = str((trace.get("verdict") or {}).get("action", "?"))
        actions[action] = actions.get(action, 0) + 1
    if actions:
        summary["actions"] = actions
    logger.info(
        f"[DEEP-THINK] {summary['reasoned']}/{summary['attempted']} traces "
        f"actions={actions or '{}'}"
    )
    return traces, summary
