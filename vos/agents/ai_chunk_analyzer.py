"""Generic LLM chunk brain — multi-line vulnerability analysis for any stack.

Single-line regex patterns see idioms; real vulnerabilities live in data
flow ACROSS lines: a request path sanitized (or not) three helpers down, a
token check that skips one branch, a format string built over several
statements. This module gives the engine an LLM-researcher pass over the
highest-risk source files of ANY target (the Solana/Rust brain only covered
Solana):

  * File selection is bounded and evidence-based: risk-token path scoring,
    size caps, MAX_FILES — the TPM budget goes to attack-surface code.
  * The prompt demands grounding and rejects the classic false-positive
    classes (constant commands, framework-standard patterns, unreachable
    "theoretical" flows, test/mock code).
  * Every returned finding is VERIFIED against the file: the cited
    vulnerable_code must appear verbatim, the line number must exist.
    Hallucinated findings are dropped — the LLM proposes, the file decides.
  * Findings map to the same STATIC_ONLY Finding objects, so everything
    downstream (ML scoring, exploit reasoning, FP confirmor, dynamic
    confirmation) applies unchanged. Nothing here is ever "confirmed".
  * Degrades gracefully: no LLM / timeout / malformed JSON = no findings,
    never a crash.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)

MAX_FILES = 3
MAX_FILE_CHARS = 9000
MAX_FINDINGS_PER_FILE = 3
DEFAULT_TIMEOUT = 90.0
MAX_TEXT_SNIPPET = 400

# Path/name tokens that mark attack-surface code (higher = higher priority).
RISK_TOKENS = (
    "http", "handler", "server", "route", "router", "api", "upload", "file",
    "serve", "auth", "exec", "command", "request", "controller", "middleware",
    "download", "proxy", "webhook", "callback", "token", "session", "admin",
    "login", "user", "internal", "grpc", "rpc",
)

SOURCE_EXTENSIONS = {
    ".go", ".js", ".ts", ".jsx", ".tsx", ".py", ".php", ".rb", ".c", ".cpp",
    ".cc", ".h", ".hpp", ".java", ".rs",
}

SKIP_DIRS = {
    "node_modules", ".git", "dist", "build", "__pycache__", ".next",
    "coverage", "test", "tests", "spec", ".venv", "venv", "vendor",
    "testdata", "mocks", "acceptance", "examples", "example", "fixtures",
    "docs", "doc", "scripts",
}

_TEST_MARKERS = ("_test.go", "_test.py", "_test.rb", ".test.js", ".test.ts",
                 ".spec.js", ".spec.ts", "_spec.rb", "mocks.go", "_mock.go")


_ANALYSIS_SYSTEM = (
    "You are VOS, a senior application-security researcher performing a "
    "code review. You are rigorous and skeptical: you report ONLY issues you "
    "can ground in the exact lines shown, that a real attacker could reach, "
    "and that are NOT framework-standard safe patterns. You never invent "
    "code, functions, or line numbers."
)

_ANALYSIS_PROMPT = """\
Review this source file for security vulnerabilities.

FILE: {file_path}

```{language}
{content}
```

Report ONLY issues that meet ALL of these tests:
1. GROUNDED: you cite the exact line_number and copy the vulnerable code
   verbatim from the file above. Never invent code or line numbers.
2. REACHABLE: a plausible attacker can influence the input or trigger the
   flow (name the entry point you imagine). Flows with no reachable entry
   point are NOT reportable.
3. REAL: not a framework-standard safe pattern, not a constant/hardcoded
   command passed to exec (argument pass-through is a separate, lower
   class), not test/mock/example code, not a style or robustness issue.

For each issue state: vulnerability type, severity (critical/high/medium/
low), CWE if you know it, the line, the exact code, WHY it is vulnerable
(trace the data flow), and the concrete security impact.

If the file has no reportable issue, return an empty list. An empty list
is a perfectly good answer — do NOT pad it.

Respond with ONLY a JSON object (no prose, no code fences):
{{
  "findings": [
    {{
      "vuln_id": "<snake_case type, e.g. path_traversal>",
      "vuln_name": "<short title>",
      "severity": "critical|high|medium|low",
      "cwe": "<CWE-xxx or empty>",
      "line_number": <int>,
      "function_name": "<enclosing function/method or empty>",
      "vulnerable_code": "<the exact code line(s), copied verbatim>",
      "why_vulnerable": "<the data-flow trace: what the attacker controls and what the code does with it>",
      "security_impact": "<concrete impact if exploited>",
      "confidence": <0.0-1.0>
    }}
  ]
}}
"""


def _score_file(path: Path, repo_root: Path) -> int:
    rel = str(path.relative_to(repo_root)).lower()
    name = path.name.lower()
    score = 0
    for token in RISK_TOKENS:
        if token in rel or token in name:
            score += 1
    # Handler-ish directories weight higher
    if any(part in ("handler", "handlers", "controller", "controllers", "api",
                    "server", "http", "serving", "routes", "internal")
           for part in path.parts):
        score += 2
    return score


def select_risk_files(
    repo_path: Path | str,
    max_files: int = MAX_FILES,
    max_size: int = 400_000,
) -> list[Path]:
    """Pick the highest-risk source files, bounded and test-excluded."""
    repo = Path(repo_path)
    scored: list[tuple[int, int, Path]] = []
    for path in repo.rglob("*"):
        try:
            if not path.is_file():
                continue
            if path.suffix.lower() not in SOURCE_EXTENSIONS:
                continue
            if any(part in SKIP_DIRS for part in path.parts):
                continue
            if any(marker in path.name for marker in _TEST_MARKERS):
                continue
            size = path.stat().st_size
            if size == 0 or size > max_size:
                continue
            score = _score_file(path, repo)
            if score <= 0:
                continue
            scored.append((-score, size, path))
        except OSError:
            continue
    scored.sort()
    return [path for _neg, _size, path in scored[:max_files]]


def _extract_json_array(text: str) -> Optional[list]:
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
    if not isinstance(data, dict):
        return None
    findings = data.get("findings")
    return findings if isinstance(findings, list) else None


def _ground_finding(item: Any, file_content: str, file_path: Path) -> Optional[dict]:
    """Verify an LLM-reported finding against the actual file — or drop it.

    Grounding rules (the hallucination filter):
      * vulnerable_code must appear verbatim (whitespace-normalized) in the
        file; otherwise the finding cites code that does not exist.
      * line_number must be within the file and point at (or adjacent to)
        the cited code.
      * severity/confidence must be sane.
    """
    if not isinstance(item, dict):
        return None
    vuln_id = str(item.get("vuln_id") or "").strip().lower().replace(" ", "_")
    if not vuln_id:
        return None
    code = str(item.get("vulnerable_code") or "").strip()
    if len(code) < 6:
        return None

    norm_content = re.sub(r"\s+", " ", file_content)
    norm_code = re.sub(r"\s+", " ", code)
    # Allow the citation to be a trimmed fragment of a longer line
    probe = norm_code[:120]
    if probe and probe not in norm_content:
        logger.debug(f"[AI-CHUNK] ungrounded code citation dropped: {vuln_id} in {file_path.name}")
        return None

    try:
        line_number = int(item.get("line_number") or 0)
    except (TypeError, ValueError):
        return None
    lines = file_content.split("\n")
    if line_number < 1 or line_number > len(lines):
        return None
    # The cited code should live on (or within 2 lines of) the cited line
    window = "\n".join(lines[max(0, line_number - 3):line_number + 2])
    if re.sub(r"\s+", " ", code[:60]) not in re.sub(r"\s+", " ", window):
        logger.debug(f"[AI-CHUNK] line/code mismatch dropped: {vuln_id} in {file_path.name}")
        return None

    severity = str(item.get("severity") or "").strip().lower()
    if severity not in ("critical", "high", "medium", "low"):
        severity = "medium"
    try:
        confidence = max(0.0, min(1.0, float(item.get("confidence") or 0.5)))
    except (TypeError, ValueError):
        confidence = 0.5

    return {
        "vuln_id": vuln_id,
        "vuln_name": str(item.get("vuln_name") or vuln_id.replace("_", " ").title())[:120],
        "category": "unknown",
        "severity": severity,
        "cwe": str(item.get("cwe") or "").strip() or "CWE-20",
        "file_path": str(file_path),
        "line_number": line_number,
        "function_name": str(item.get("function_name") or "")[:80],
        "vulnerable_code": code[:MAX_TEXT_SNIPPET],
        "full_function": "",
        "why_vulnerable": str(item.get("why_vulnerable") or "")[:800],
        "security_impact": str(item.get("security_impact") or "")[:600],
        "confidence": confidence,
        "tags": ["ai_chunk_analysis", severity],
        "source": "ai_chunk_analyzer",
    }


def _language_for(path: Path) -> str:
    suffix = path.suffix.lower()
    return {
        ".go": "go", ".py": "python", ".php": "php", ".rb": "ruby",
        ".java": "java", ".rs": "rust", ".c": "c", ".h": "c",
        ".cpp": "cpp", ".cc": "cpp", ".hpp": "cpp",
        ".ts": "typescript", ".tsx": "typescript",
    }.get(suffix, "javascript")


async def analyze_files_with_ai(
    repo_path: Path | str,
    files: list[Path],
    llm: Any = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_findings_per_file: int = MAX_FINDINGS_PER_FILE,
) -> tuple[list[dict], dict]:
    """Run the LLM review pass over selected files. Never raises."""
    repo = Path(repo_path)
    summary: dict[str, Any] = {
        "files_selected": len(files),
        "files": [str(Path(f).name) for f in files],
        "files_analyzed": 0,
        "findings": 0,
        "dropped_ungrounded": 0,
    }
    if not files:
        return [], summary

    if llm is None:
        try:
            from vos.llm.router import LLMRouter
            llm = LLMRouter()
        except Exception as exc:
            summary["error"] = f"LLM router unavailable: {exc}"
            logger.warning(f"[AI-CHUNK] {summary['error']}")
            return [], summary

    findings: list[dict] = []
    seen: set[tuple[str, int, str]] = set()

    for path in files:
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError as exc:
            logger.debug(f"[AI-CHUNK] cannot read {path}: {exc}")
            continue
        content = content[:MAX_FILE_CHARS]
        prompt = _ANALYSIS_PROMPT.format(
            file_path=str(path.relative_to(repo)) if path.is_relative_to(repo) else str(path),
            language=_language_for(path),
            content=content,
        )
        try:
            response = await asyncio.wait_for(
                llm.generate(
                    prompt,
                    system_prompt=_ANALYSIS_SYSTEM,
                    temperature=0.1,
                    max_tokens=8192,  # structured JSON; reasoning models need headroom
                ),
                timeout=timeout,
            )
        except asyncio.TimeoutError:
            logger.warning(f"[AI-CHUNK] LLM timed out for {path.name}")
            continue
        except Exception as exc:
            logger.warning(f"[AI-CHUNK] LLM error for {path.name}: {exc}")
            continue
        text = getattr(response, "content", None)
        if not isinstance(text, str):
            text = str(response or "")
        items = _extract_json_array(text)
        if items is None:
            logger.debug(f"[AI-CHUNK] no parsable JSON for {path.name}")
            summary["files_analyzed"] += 1
            continue
        summary["files_analyzed"] += 1
        kept_for_file = 0
        for item in items:
            if kept_for_file >= max_findings_per_file:
                break
            grounded = _ground_finding(item, content, path)
            if grounded is None:
                summary["dropped_ungrounded"] += 1
                continue
            key = (grounded["file_path"], grounded["line_number"], grounded["vuln_id"])
            if key in seen:
                continue
            seen.add(key)
            findings.append(grounded)
            kept_for_file += 1

    summary["findings"] = len(findings)
    logger.info(
        f"[AI-CHUNK] analyzed {summary['files_analyzed']}/{summary['files_selected']} files: "
        f"{summary['findings']} grounded findings, "
        f"{summary['dropped_ungrounded']} ungrounded dropped"
    )
    return findings, summary


async def analyze_generic(
    repo_path: Path | str,
    llm: Any = None,
    max_files: int = MAX_FILES,
    timeout: float = DEFAULT_TIMEOUT,
) -> tuple[list[dict], dict]:
    """Select high-risk files and run the AI review pass. Never raises."""
    try:
        files = select_risk_files(repo_path, max_files=max_files)
    except Exception as exc:
        logger.warning(f"[AI-CHUNK] file selection failed: {exc}")
        return [], {"error": str(exc)}
    return await analyze_files_with_ai(
        repo_path, files, llm=llm, timeout=timeout
    )