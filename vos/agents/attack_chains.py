"""Kill-chain assembly from confirmed findings — the Decepticon-style capability.

A single confirmed vulnerability is a finding; a *chain* of them is a
compromise. This module assembles attack chains from the confirmed findings
of an engagement using deterministic, evidence-grounded rules (no LLM, no
hallucinated links):

  1. Every confirmed finding is classified into a kill-chain ROLE from its
     real evidence (exploitation notes, HTTP responses, PoC output):
     initial_access / execution / data_exfil / data_access / client_side /
     internal_access / privilege.
  2. Findings covering 2+ distinct roles are assembled into a chain,
     ordered by kill-chain progression.
  3. The chain records what is demonstrated (links + evidence), the
     combined impact/severity, and — the part that makes it useful for
     further testing — the EVIDENCE GAPS: which missing roles would
     complete the kill chain, and what an attacker still could not do.

A chain is never claimed from static pattern hits: only findings that
reached the confirmed list (dynamic evidence required) become links.
"""

from __future__ import annotations

import uuid
from typing import Any, Optional

# Kill-chain progression order (earlier = closer to initial compromise).
ROLE_ORDER = [
    "initial_access",
    "execution",
    "privilege",
    "data_exfil",
    "data_access",
    "internal_access",
    "client_side",
]

# Roles whose absence would complete (or extend) a chain — used for the
# evidence-gap analysis forwarded to exploit development and the reporter.
CHAIN_COMPLETION = {
    "execution": "no confirmed code/command execution vector — remote code execution would complete full host compromise",
    "privilege": "no confirmed privilege-escalation vector — standing at the gained access level only",
    "data_exfil": "no confirmed data-exfiltration vector beyond the gained access itself",
    "initial_access": "no confirmed unauthenticated entry point — chain assumes prior access",
}

_EVIDENCE_MARKERS: list[tuple[str, tuple[str, ...]]] = [
    ("initial_access", (
        "authentication bypass", "auth bypass", "admin token", "role\":\"admin",
        "session token", "credential", "login bypass", "jwt", "default credentials",
        "missing authentication",
    )),
    ("execution", (
        "command injection", "code execution", "rce", "remote code", "os command",
        "eval", "deserialization", "exec(", "system(", "subprocess",
    )),
    ("privilege", (
        "privilege escalation", "elevat", "admin role", "role=admin", "sudo",
        "improper privilege",
    )),
    ("data_exfil", (
        "data exfiltration", "exfiltrat", "file read", "file disclosure",
        "path traversal", "directory traversal", "database disclosure",
        "dump", "sensitive information", "information disclosure", "leak",
    )),
    ("data_access", (
        "sql error", "sqlite", "syntax error", "boolean", "time-based", "blind",
        "query manipulation", "data retrieval", "database error",
    )),
    ("internal_access", (
        "ssrf", "internal network", "metadata", "localhost service", "cloud metadata",
    )),
    ("client_side", (
        "xss", "cross-site scripting", "script execution", "session hijack",
        "cookie theft", "dom ",
    )),
]


def _finding_text(finding: dict) -> str:
    parts: list[str] = [
        str(finding.get("vuln_id") or ""),
        str(finding.get("vuln_name") or ""),
        str(finding.get("why_vulnerable") or ""),
    ]
    parts.extend(str(e) for e in (finding.get("exploitation_evidence") or []))
    http = finding.get("http_response") or {}
    parts.append(str(http.get("body_preview") or ""))
    parts.append(str(http.get("output_preview") or ""))
    poc = http.get("poc_evidence")
    if poc:
        parts.append(str(poc))
    return " ".join(parts).lower()


def classify_link(finding: dict) -> Optional[str]:
    """Classify a confirmed finding into a kill-chain role from its evidence.

    Returns None when the evidence does not support any role (the finding is
    then excluded from chains rather than force-fitted).
    """
    text = _finding_text(finding)
    if not text.strip():
        return None
    for role, markers in _EVIDENCE_MARKERS:
        if any(marker in text for marker in markers):
            return role
    # Vulnerability-type fallback (weaker than evidence markers).
    vuln = str(finding.get("vuln_id") or "").lower()
    type_roles = {
        "sql_injection": "data_access",
        "command_injection": "execution",
        "code_injection": "execution",
        "unsafe_deserialization": "execution",
        "path_traversal": "data_exfil",
        "information_disclosure": "data_exfil",
        "ssrf": "internal_access",
        "xss": "client_side",
        "broken_access_control": "initial_access",
    }
    return type_roles.get(vuln)


def _role_severity(role: str) -> str:
    return {
        "execution": "critical",
        "initial_access": "high",
        "privilege": "high",
        "data_exfil": "high",
        "data_access": "medium",
        "internal_access": "medium",
        "client_side": "medium",
    }.get(role, "medium")


_SEVERITY_RANK = {"critical": 3, "high": 2, "medium": 1, "low": 0, "info": 0}


def build_attack_chains(confirmed: list[dict]) -> list[dict]:
    """Assemble kill chains from confirmed findings (2+ distinct roles).

    Returns a list of chain dicts; empty when no finding covers two or more
    roles. Deterministic and evidence-grounded — never raises on odd input.
    """
    try:
        links_by_role: dict[str, list[dict]] = {}
        for finding in confirmed or []:
            role = classify_link(finding)
            if not role:
                continue
            links_by_role.setdefault(role, []).append(
                {
                    "vuln_id": finding.get("vuln_id"),
                    "vuln_name": finding.get("vuln_name"),
                    "role": role,
                    "file_path": finding.get("file_path"),
                    "line_number": finding.get("line_number"),
                    "severity": str(finding.get("severity") or "").lower(),
                    "confidence": finding.get("confidence", 0.0),
                    "evidence": (finding.get("exploitation_evidence") or [])[:3],
                }
            )

        roles_present = [r for r in ROLE_ORDER if r in links_by_role]
        if len(roles_present) < 2:
            return []

        links: list[dict] = []
        for role in roles_present:
            links.extend(links_by_role[role])

        combined_severity = max(
            (link["severity"] for link in links),
            key=lambda s: _SEVERITY_RANK.get(s, 0),
            default="medium",
        )
        # Execution anywhere in a demonstrated chain is a critical outcome.
        if "execution" in roles_present:
            combined_severity = "critical"
        combined_confidence = min(
            (float(link.get("confidence") or 0.0) for link in links), default=0.0
        )

        narrative_parts = [
            f"{link['vuln_id'] or link['vuln_name'] or 'finding'} "
            f"({link['role']}) at "
            f"{str(link.get('file_path') or '?').split('/')[-1]}:{link.get('line_number')}"
            for link in links
        ]
        narrative = (
            "Demonstrated kill chain: " + " -> ".join(narrative_parts) + ". "
            "Every link above is backed by dynamic evidence from the engagement."
        )

        gaps = [
            note
            for role, note in CHAIN_COMPLETION.items()
            if role not in roles_present and role in ("execution", "privilege", "data_exfil")
        ]
        if "initial_access" not in roles_present:
            gaps.append(CHAIN_COMPLETION["initial_access"])

        impact_bits = []
        if "initial_access" in roles_present:
            impact_bits.append("attacker entry without valid credentials")
        if "execution" in roles_present:
            impact_bits.append("code execution on the target")
        if "data_exfil" in roles_present or "data_access" in roles_present:
            impact_bits.append("access to data beyond the entry point")
        if "client_side" in roles_present:
            impact_bits.append("client-side session impact")
        combined_impact = "; ".join(impact_bits) or "multi-stage compromise path"

        return [
            {
                "chain_id": f"CHAIN-{uuid.uuid4().hex[:8].upper()}",
                "roles": roles_present,
                "links": links,
                "narrative": narrative,
                "combined_impact": combined_impact,
                "combined_severity": combined_severity,
                "combined_confidence": round(combined_confidence, 3),
                "evidence_gaps": gaps,
                "source": "rule_based_evidence",
            }
        ]
    except Exception:
        # Chain assembly must never break the engagement.
        return []