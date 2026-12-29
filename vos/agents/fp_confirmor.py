"""False-positive confirmation — independent adversarial review of the draft report.

The reporter drafts the findings report; before it is finalised this module's
agent receives that draft and reviews EVERY confirmed finding adversarially,
in a structured debate with the finding's author agent:

    1. PROSECUTOR (false-positive confirmor persona): challenges the finding —
       if this vulnerability was found, what impact was ACTUALLY made by the
       evidence? what does it really affect? is the claimed severity justified,
       or is the proof weaker than the claim?
    2. DEFENDER (the author agent persona): defends the finding using ONLY the
       real evidence collected (HTTP responses, PoC output, exit codes,
       on-chain deltas) — never speculation.
    3. ARBITER: after the debate, decides the final verdict — false positive
       or not, the CONFIRMED severity, the real-world impact, and what the PoC
       missed (additional checks that should have been run).

The verdicts are forwarded back to the reporter, which renders them in the
final report (false positives are moved out of the confirmed list, severity
adjustments are recorded with their original value).

Grounded, bounded and graceful, like the rest of the engine: per-call LLM
timeouts, JSON-schema parsing, a concurrency cap so a rate-limited provider
cannot be hammered, and an evidence-based heuristic fallback when the LLM is
unavailable — the review never crashes or stalls the pipeline.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)


# Maximum number of confirmed findings to debate per engagement and the
# per-call LLM budget. Both are deliberately bounded so a slow/flaky provider
# cannot stall the whole pipeline. The timeout exceeds the provider's
# worst-case 429 backoff (Groq free tier: 8K TPM, retry waits of 30s+ are
# normal) so a debate turn is not lost to a timeout a retry would have
# survived.
MAX_REVIEWED_FINDINGS = 8
REVIEW_TIMEOUT = 120.0
# Concurrent per-finding debates; Groq-style rate limits punish bursts
# (gpt-oss-120b on-demand tier: 8000 tokens/minute).
MAX_CONCURRENT_DEBATES = 2

VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")

# Paths that should never produce a real application vulnerability.
_FP_PATH_MARKERS = (
    "/node_modules/", "/vendor/", "/.min.", ".min.js", ".min.css",
    "/tests/", "/test/", "/__tests__/", "/spec/", ".spec.", ".test.",
    "/hacking-instructor/", "/e2e/", "/cypress/",
)


_PROSECUTOR_SYSTEM = (
    "You are the VOS False-Positive Confirmor acting as PROSECUTOR in an "
    "adversarial review. You do not accept findings at face value: you demand "
    "that the evidence actually prove the claimed impact. You are rigorous but "
    "fair — you argue from the evidence, never from imagination."
)

_PROSECUTOR_PROMPT = """\
You are reviewing ONE confirmed finding from a security report BEFORE the
report is finalised. Your job is to challenge it.

TARGET: {repo_name}  ({ecosystem})
FINDING: {vuln_name} ({vuln_id})  claimed severity: {severity}  CWE: {cwe}
LOCATION: {file_path}:{line_number}  function: {function_name}

CLAIMED VULNERABILITY NOTE:
{why_vulnerable}

VULNERABLE CODE:
```
{vulnerable_code}
```

EVIDENCE COLLECTED SO FAR (this is ALL the proof that exists):
{evidence_block}

Answer these questions strictly from the evidence above — no speculation:
1. If this vulnerability was found, what impact was ACTUALLY made by the
   evidence? (Not what COULD happen — what was demonstrated.)
2. What does this finding REALLY affect (data, users, systems, funds)?
3. Is the claimed severity justified by the evidence, or is the proof weaker
   than the claim? Where exactly is the evidence thin, absent, or
   self-contradictory?
4. Could a SAFE implementation produce the same evidence?

Respond with ONLY a JSON object (no prose, no code fences):
{{
  "impact_actually_demonstrated": "<what the evidence genuinely proves>",
  "what_it_really_affects": "<real blast radius per the evidence>",
  "severity_challenge": "<why the claimed severity is or is not justified, citing evidence>",
  "weakest_evidence": "<the single weakest point of the proof>",
  "fp_arguments": ["<argument 1>", "<argument 2>"],
  "safe_system_would_look_like": "<what identical evidence would look like on a safe target>"
}}
"""

_DEFENDER_SYSTEM = (
    "You are the VOS agent that ORIGINALLY PRODUCED a finding, defending it in "
    "an adversarial false-positive review. You defend ONLY with the real "
    "evidence you collected (HTTP responses, PoC output, exit codes, on-chain "
    "state deltas). You never invent evidence; if the proof is thin you "
    "concede honestly and state what additional test would settle it."
)

_DEFENDER_PROMPT = """\
The PROSECUTOR is challenging your finding. Respond with your defense.

TARGET: {repo_name}  ({ecosystem})
FINDING: {vuln_name} ({vuln_id})  severity: {severity}
LOCATION: {file_path}:{line_number}

EVIDENCE YOU COLLECTED:
{evidence_block}

VULNERABLE CODE:
```
{vulnerable_code}
```

PROSECUTOR'S CHALLENGE:
{prosecutor_block}

Defend the finding using ONLY the evidence above. Be specific: quote the
actual observed results (status codes, response contents, PoC output, exit
codes). If a challenge is correct and the evidence truly does not support the
claim, CONCEDE that point explicitly rather than fabricating support.

Respond with ONLY a JSON object (no prose, no code fences):
{{
  "defense": "<your case, grounded in the observed evidence>",
  "evidence_cited": ["<specific observed fact 1>", "<specific observed fact 2>"],
  "impact_demonstrated": "<the impact the evidence actually demonstrates>",
  "severity_justification": "<why the severity follows from the evidence>",
  "concessions": ["<points you concede to the prosecutor, if any>"]
}}
"""

_ARBITER_SYSTEM = (
    "You are the VOS False-Positive Confirmor acting as final ARBITER after an "
    "adversarial debate between the prosecutor and the finding's author agent. "
    "You weigh both sides strictly against the collected evidence and produce "
    "the final, honest verdict. Your verdict decides what the final report "
    "says — accuracy matters more than either side winning."
)

_ARBITER_PROMPT = """\
Adjudicate this finding after the debate. Weigh both sides ONLY against the
collected evidence.

TARGET: {repo_name}  ({ecosystem})
FINDING: {vuln_name} ({vuln_id})  claimed severity: {severity}  CWE: {cwe}
LOCATION: {file_path}:{line_number}  function: {function_name}

EVIDENCE COLLECTED:
{evidence_block}

PROSECUTOR (false-positive confirmor):
{prosecutor_block}

DEFENDER (author agent):
{defender_block}

Decide, strictly from the evidence:
1. FALSE POSITIVE? Is this finding not a real vulnerability, or is the
   evidence too weak to support ANY confirmed finding? (A finding with real
   demonstrated impact is NOT a false positive, even if its severity is wrong.)
2. What is the CONFIRMED severity — after weighing both sides? Choose from:
   critical, high, medium, low, info.
3. What does this vulnerability ACTUALLY affect, and what impact was made?
4. What did the PoC/evidence MISS — what additional check would make the
   proof airtight (or disprove it)?

Respond with ONLY a JSON object (no prose, no code fences):
{{
  "is_false_positive": <true|false>,
  "confirmed_severity": "critical|high|medium|low|info",
  "impact_assessment": "<the impact that is actually established>",
  "what_it_affects": "<real-world blast radius: data, users, systems, funds>",
  "poc_missed": ["<missing check 1>", "<missing check 2>"],
  "confidence": <0.0-1.0>,
  "reasoning": "<final weighing of both sides against the evidence>"
}}
"""


# =============================================================================
# Evidence extraction / formatting
# =============================================================================

def _evidence_block(finding: dict) -> str:
    """Render everything the pipeline actually observed for this finding."""
    parts: list[str] = []

    evidence = finding.get("exploitation_evidence") or []
    if evidence:
        parts.append("Exploitation evidence notes:\n- " + "\n- ".join(str(e) for e in evidence))

    exploit = finding.get("exploit") or {}
    if exploit.get("method"):
        parts.append(
            f"Exploit request: {exploit.get('method')} {exploit.get('endpoint')}\n"
            f"Payload: {str(exploit.get('payload') or '')[:400]}\n"
            f"Headers: {json.dumps(exploit.get('headers') or {}, default=str)[:200]}"
        )

    http_resp = finding.get("http_response") or {}
    if http_resp.get("status_code") is not None or http_resp.get("status"):
        parts.append(
            f"HTTP response: status {http_resp.get('status_code') or http_resp.get('status')}\n"
            f"Body preview: {str(http_resp.get('body_preview') or '')[:500]}"
        )
    if exploit.get("method") == "ANCHOR-TEST" or http_resp.get("test_command"):
        poc_lines = [f"PoC runner: {exploit.get('runner') or http_resp.get('runner', '?')}"]
        if http_resp.get("exit_code") is not None:
            poc_lines.append(f"PoC exit code: {http_resp.get('exit_code')}")
        if http_resp.get("poc_evidence"):
            poc_lines.append(f"On-chain/PoC evidence: {json.dumps(http_resp['poc_evidence'], default=str)[:600]}")
        if http_resp.get("output_preview"):
            poc_lines.append(f"PoC output:\n{str(http_resp['output_preview'])[:800]}")
        parts.append("\n".join(poc_lines))

    steps = finding.get("reproduction_steps") or []
    if steps:
        parts.append("Reproduction steps:\n" + "\n".join(f"- {s}" for s in steps[:8]))

    kb = finding.get("kb_match")
    if kb:
        parts.append(f"Knowledge-base match: {json.dumps(kb, default=str)[:300]}")
    ml = finding.get("ml_assessment") or {}
    if ml.get("type"):
        ml_line = (
            f"Local ML model assessment: type {ml['type']['label']} "
            f"({ml['type']['confidence']:.0%} confidence)"
        )
        if ml.get("severity"):
            ml_line += (
                f"; severity {ml['severity']['label']} ({ml['severity']['confidence']:.0%})"
            )
        parts.append(ml_line)
    conf = finding.get("confirmation") or {}
    if conf.get("status"):
        parts.append(
            f"PoC confirmation attempt: {conf['status']} — {conf.get('reason', '')}"
        )
        for ev in (conf.get("evidence") or [])[:2]:
            parts.append(f"  - {ev}")
    related = finding.get("related_cves") or []
    if related:
        parts.append("Related CVEs (reference only): " + ", ".join(str(c) for c in related[:5]))

    if not parts:
        parts.append("(NO dynamic evidence attached — static/pattern match only)")
    return "\n\n".join(parts)


def _prosecutor_block(prov: dict) -> str:
    return json.dumps(prov, indent=1, default=str)[:2500] if prov else "(prosecutor unavailable)"


def _defender_block(prov: dict) -> str:
    return json.dumps(prov, indent=1, default=str)[:2500] if prov else "(defender unavailable)"


def _author_identity(finding: dict) -> str:
    """Best-effort identity of the agent that produced the finding."""
    source = str(finding.get("source") or "").strip()
    if source:
        return source
    runner = str((finding.get("exploit") or {}).get("runner") or "").strip()
    if runner:
        return runner
    if finding.get("kb_match"):
        return "kb_matching agent"
    return "the static analysis agent"


# =============================================================================
# LLM plumbing
# =============================================================================

def _extract_json(text: str) -> Optional[dict]:
    """Parse an LLM JSON response tolerantly (code fences, leading prose)."""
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
        data = json.loads(cleaned[start:end + 1])
    except (ValueError, TypeError):
        return None
    return data if isinstance(data, dict) else None


def _str_list(data: dict, key: str, limit: int = 6) -> list[str]:
    val = data.get(key)
    if isinstance(val, list):
        return [str(v).strip() for v in val if str(v).strip()][:limit]
    if isinstance(val, str) and val.strip():
        return [val.strip()][:limit]
    return []


def _clamp_confidence(val: Any) -> float:
    try:
        conf = float(val)
    except (TypeError, ValueError):
        return 0.5
    return max(0.0, min(1.0, conf))


async def _llm_call(llm: Any, prompt: str, system: str, timeout: float, temperature: float = 0.2) -> Optional[str]:
    """One timeout-guarded LLM call; None on any failure (never raises)."""
    try:
        response = await asyncio.wait_for(
            llm.generate(prompt, system_prompt=system, temperature=temperature),
            timeout=timeout,
        )
    except asyncio.TimeoutError:
        logger.warning(f"[FP-REVIEW] LLM timed out after {timeout:.0f}s")
        return None
    except Exception as exc:
        logger.warning(f"[FP-REVIEW] LLM error: {exc}")
        return None
    text = getattr(response, "content", None)
    return text if isinstance(text, str) else str(response or "")


# =============================================================================
# Heuristic fallback (no LLM available)
# =============================================================================

def _heuristic_review(finding: dict) -> dict:
    """Evidence-based verdict used when the LLM debate cannot run.

    Rules are conservative and explicit: dynamic evidence keeps the finding
    confirmed at its current severity; vendor/test-file locations are flagged
    as false-positive candidates; a confirmed finding with NO dynamic evidence
    at all is kept but flagged with a verification gap.
    """
    file_path = str(finding.get("file_path") or "").lower()
    http_resp = finding.get("http_response") or {}
    exploit = finding.get("exploit") or {}

    has_http = bool(http_resp.get("status_code") or http_resp.get("status"))
    has_poc = http_resp.get("exit_code") is not None or bool(http_resp.get("poc_evidence"))
    has_notes = bool(finding.get("exploitation_evidence"))
    dynamic = has_http or has_poc or has_notes

    is_vendor = any(marker in file_path for marker in _FP_PATH_MARKERS)

    if is_vendor and not dynamic:
        return {
            "is_false_positive": True,
            "confirmed_severity": str(finding.get("severity") or "info").lower(),
            "impact_assessment": "No dynamic evidence; location matches vendor/test-file patterns.",
            "what_it_affects": "Unknown — nothing was demonstrated.",
            "poc_missed": ["Run the finding against the live target to confirm or refute."],
            "confidence": 0.7,
            "reasoning": "Heuristic: finding located in vendor/test assets with no dynamic evidence.",
        }

    if not dynamic:
        return {
            "is_false_positive": False,
            "confirmed_severity": str(finding.get("severity") or "medium").lower(),
            "impact_assessment": "Unverified — no dynamic evidence attached to this finding.",
            "what_it_affects": "Unknown — requires dynamic confirmation.",
            "poc_missed": ["No HTTP/PoC evidence attached; execute the exploit against the live target."],
            "confidence": 0.4,
            "reasoning": "Heuristic: confirmed status without dynamic evidence; verification gap flagged.",
        }

    demonstrated: list[str] = []
    if has_http:
        demonstrated.append(f"HTTP {http_resp.get('status_code') or http_resp.get('status')} observed")
    if has_poc:
        demonstrated.append(f"PoC executed (exit code {http_resp.get('exit_code')})")
    if has_notes:
        demonstrated.append("exploitation evidence notes recorded")

    return {
        "is_false_positive": False,
        "confirmed_severity": str(finding.get("severity") or "medium").lower(),
        "impact_assessment": "Dynamic evidence present: " + "; ".join(demonstrated) + ".",
        "what_it_affects": "As claimed by the exploitation evidence.",
        "poc_missed": [],
        "confidence": 0.7,
        "reasoning": "Heuristic: dynamic evidence attached; severity maintained pending LLM debate.",
    }


# =============================================================================
# The debate
# =============================================================================

def _format_context(finding: dict, repo_name: str, ecosystem: str) -> dict:
    return {
        "repo_name": repo_name,
        "ecosystem": ecosystem,
        "vuln_name": finding.get("vuln_name") or finding.get("vuln_id") or "unknown",
        "vuln_id": finding.get("vuln_id", "unknown"),
        "severity": str(finding.get("severity") or "unknown"),
        "cwe": finding.get("cwe") or "N/A",
        "file_path": finding.get("file_path", "?"),
        "line_number": finding.get("line_number", 0),
        "function_name": finding.get("function_name", "?"),
        "why_vulnerable": (finding.get("why_vulnerable") or "(none)").strip()[:800],
        "vulnerable_code": (finding.get("vulnerable_code") or "").strip()[:1200],
        "evidence_block": _evidence_block(finding),
    }


async def _debate_one(
    finding: dict,
    repo_name: str,
    ecosystem: str,
    llm: Any,
    timeout: float,
) -> dict:
    """Run prosecutor -> defender -> arbiter for ONE finding.

    Any LLM failure at any stage degrades to the heuristic verdict for that
    finding; the debate never raises.
    """
    ctx = _format_context(finding, repo_name, ecosystem)
    base = {
        "finding_id": finding.get("id"),
        "vuln_id": finding.get("vuln_id", ""),
        "location": f"{ctx['file_path']}:{ctx['line_number']}",
        "original_severity": ctx["severity"].lower(),
        "author_agent": _author_identity(finding),
    }

    # --- Turn 1: prosecutor -------------------------------------------------
    prosecutor_raw = await _llm_call(
        llm,
        _PROSECUTOR_PROMPT.format(**ctx),
        _PROSECUTOR_SYSTEM,
        timeout,
        temperature=0.2,
    )
    prosecutor = _extract_json(prosecutor_raw) if prosecutor_raw else None

    # --- Turn 2: defender (author agent) ------------------------------------
    defender_ctx = dict(ctx)
    defender_ctx["prosecutor_block"] = _prosecutor_block(prosecutor or {})
    defender_raw = await _llm_call(
        llm,
        _DEFENDER_PROMPT.format(**defender_ctx),
        _DEFENDER_SYSTEM,
        timeout,
        temperature=0.3,
    )
    defender = _extract_json(defender_raw) if defender_raw else None

    # --- Turn 3: arbiter ----------------------------------------------------
    if prosecutor is None and defender is None:
        # LLM debate entirely unavailable for this finding: heuristic verdict.
        heuristic = _heuristic_review(finding)
        return {
            **base,
            **heuristic,
            "review_mode": "heuristic",
            "debate": {"prosecutor": None, "defender": None, "arbiter": None},
        }

    arbiter_ctx = dict(ctx)
    arbiter_ctx["prosecutor_block"] = _prosecutor_block(prosecutor or {})
    arbiter_ctx["defender_block"] = _defender_block(defender or {})
    arbiter_raw = await _llm_call(
        llm,
        _ARBITER_PROMPT.format(**arbiter_ctx),
        _ARBITER_SYSTEM,
        timeout,
        temperature=0.1,
    )
    arbiter = _extract_json(arbiter_raw)

    if arbiter is None:
        # Debate ran partially but adjudication failed: fall back to heuristic.
        heuristic = _heuristic_review(finding)
        return {
            **base,
            **heuristic,
            "review_mode": "heuristic",
            "debate": {"prosecutor": prosecutor, "defender": defender, "arbiter": None},
        }

    severity = str(arbiter.get("confirmed_severity") or "").strip().lower()
    if severity not in VALID_SEVERITIES:
        # Model deviated from the schema: keep the claimed severity and note it.
        severity = ctx["severity"].lower()
        if severity not in VALID_SEVERITIES:
            severity = "medium"

    is_fp = bool(arbiter.get("is_false_positive"))
    if isinstance(arbiter.get("is_false_positive"), str):
        is_fp = arbiter["is_false_positive"].strip().lower() in ("true", "yes")

    return {
        **base,
        "is_false_positive": is_fp,
        "confirmed_severity": severity,
        "impact_assessment": str(arbiter.get("impact_assessment") or "").strip()[:800],
        "what_it_affects": str(arbiter.get("what_it_affects") or "").strip()[:600],
        "poc_missed": _str_list(arbiter, "poc_missed"),
        "confidence": _clamp_confidence(arbiter.get("confidence")),
        "reasoning": str(arbiter.get("reasoning") or "").strip()[:1200],
        "review_mode": "llm_debate",
        "debate": {"prosecutor": prosecutor, "defender": defender, "arbiter": arbiter},
    }


async def review_draft_report(
    draft_findings: list[dict],
    repo_path: Path | str = ".",
    ecosystem: str = "generic",
    llm: Any = None,
    max_findings: int = MAX_REVIEWED_FINDINGS,
    timeout: float = REVIEW_TIMEOUT,
) -> tuple[list[dict], dict]:
    """Adversarially review the reporter's draft findings (the report payload).

    Returns ``(reviews, summary)``. Each review is a verdict dict keyed by
    finding id with ``is_false_positive``, ``confirmed_severity``, impact
    assessment, missed-PoC checks and the full debate transcript. Never
    raises: on provider failure it returns heuristic verdicts plus an error
    note in the summary.
    """
    repo = Path(repo_path)
    repo_name = repo.name or str(repo)
    summary: dict[str, Any] = {
        "attempted": 0,
        "reviewed": 0,
        "false_positives": 0,
        "severity_adjusted": 0,
        "maintained": 0,
        "llm_debates": 0,
        "heuristic_fallbacks": 0,
    }
    if not draft_findings:
        return [], summary

    if llm is None:
        try:
            from vos.llm.router import LLMRouter
            llm = LLMRouter()
        except Exception as exc:  # pragma: no cover - defensive
            summary["error"] = f"LLM router unavailable: {exc}"
            logger.warning(f"[FP-REVIEW] {summary['error']}; using heuristic verdicts")

    # Review the highest-impact findings first within the bounded budget.
    severity_rank = {s: i for i, s in enumerate(VALID_SEVERITIES)}

    def _rank(f: dict) -> int:
        return severity_rank.get(str(f.get("severity") or "").lower(), len(VALID_SEVERITIES))

    candidates = sorted(draft_findings, key=_rank)[:max_findings]
    summary["attempted"] = len(candidates)

    llm_available = llm is not None
    semaphore = asyncio.Semaphore(MAX_CONCURRENT_DEBATES)

    async def review_one(finding: dict) -> dict:
        if not llm_available:
            return {
                **{
                    "finding_id": finding.get("id"),
                    "vuln_id": finding.get("vuln_id", ""),
                    "location": f"{finding.get('file_path')}:{finding.get('line_number')}",
                    "original_severity": str(finding.get("severity") or "").lower(),
                    "author_agent": _author_identity(finding),
                },
                **_heuristic_review(finding),
                "review_mode": "heuristic",
                "debate": {"prosecutor": None, "defender": None, "arbiter": None},
            }
        async with semaphore:
            return await _debate_one(finding, repo_name, ecosystem, llm, timeout)

    try:
        reviews = await asyncio.gather(*(review_one(f) for f in candidates))
    except Exception as exc:  # pragma: no cover - defensive
        summary["error"] = str(exc)
        logger.warning(f"[FP-REVIEW] batch failed: {exc}")
        return [], summary

    for finding, review in zip(candidates, reviews):
        review["severity_changed"] = (
            review.get("review_mode") == "llm_debate"
            and not review.get("is_false_positive")
            and review.get("confirmed_severity") != review.get("original_severity")
        )
        summary["reviewed"] += 1
        if review.get("review_mode") == "llm_debate":
            summary["llm_debates"] += 1
        else:
            summary["heuristic_fallbacks"] += 1
        if review.get("is_false_positive"):
            summary["false_positives"] += 1
        elif review.get("severity_changed"):
            summary["severity_adjusted"] += 1
        else:
            summary["maintained"] += 1

    logger.info(
        f"[FP-REVIEW] reviewed {summary['reviewed']}/{summary['attempted']} findings: "
        f"{summary['false_positives']} false positives, "
        f"{summary['severity_adjusted']} severity-adjusted, "
        f"{summary['maintained']} maintained "
        f"({summary['llm_debates']} LLM debates, {summary['heuristic_fallbacks']} heuristic)"
    )
    return reviews, summary