"""CVE-style advisory generation for novel (unmatched) confirmed findings.

VOS cannot assign real CVE IDs (those come from CNA/NVD), but every
confirmed finding that matches no known CVE is documented as a
``VOS-ADV-<year>-<seq>`` advisory with CVE-Request-grade detail, plus a
ready-to-file ``cve_request_draft.md``. This is the "craft new CVEs"
capability: novel vulns leave the engagement as formal, attributable
security advisories.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_ID_RE = re.compile(r"VOS-ADV-(\d{4})-(\d{4})")
_KNOWN_SEVERITIES = ("critical", "high", "medium", "low", "info")


def _next_id(out_dir: Path, year: int) -> str:
    seq = 1
    try:
        for existing in out_dir.glob("VOS-ADV-*"):
            match = _ID_RE.match(existing.name.split(".")[0])
            if match and int(match.group(1)) == year:
                seq = max(seq, int(match.group(2)) + 1)
    except OSError:
        pass
    return f"VOS-ADV-{year}-{seq:04d}"


def _severity_of(vuln: dict) -> str:
    ml = vuln.get("ml_assessment") or {}
    for source in (ml, vuln):
        if not isinstance(source, dict):
            continue
        sev = str(
            source.get("severity") or source.get("predicted_severity") or ""
        ).lower()
        if sev in _KNOWN_SEVERITIES:
            return sev
    return "high"


def _evidence_lines(vuln: dict) -> list[str]:
    lines: list[str] = []
    evidence = vuln.get("exploitation_evidence") or []
    if isinstance(evidence, list):
        for ev in evidence[:8]:
            lines.append(f"- {str(ev)[:400]}")
    exploit = vuln.get("exploit") or {}
    if isinstance(exploit, dict) and exploit:
        method = exploit.get("method", "?")
        endpoint = exploit.get("endpoint", "?")
        payload = str(exploit.get("payload", ""))[:200]
        lines.append(
            f"- Exploit: `{method} {endpoint}`"
            + (f" payload: `{payload}`" if payload else "")
        )
    return lines


def generate_advisories(state: Any, out_dir: Path) -> list[dict]:
    """Write one advisory (md + json) per novel confirmed vulnerability.

    A finding is "novel" when the KB matched no CVE for it. Returns the
    list of advisory records and stores ``advisory_draft`` (the CVE
    Request draft path) on ``state.metadata`` when anything is generated.
    Never raises.
    """
    try:
        confirmed = list(getattr(state, "confirmed_vulnerabilities", []) or [])
        novel = [
            v
            for v in confirmed
            if isinstance(v, dict) and not (v.get("related_cves") or v.get("kb_match"))
        ]
        if not novel:
            return []

        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        year = datetime.utcnow().year
        now_iso = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
        target_name = getattr(state, "target_name", "") or Path(
            getattr(state, "target_path", ".")
        ).name
        investigation_id = str(getattr(state, "investigation_id", "unknown"))

        generated: list[dict] = []
        draft_entries: list[dict] = []

        for vuln in novel:
            adv_id = _next_id(out_dir, year)
            severity = _severity_of(vuln)
            title = str(
                vuln.get("vuln_name")
                or vuln.get("vuln_id")
                or vuln.get("title")
                or "Novel vulnerability"
            )
            file_path = str(vuln.get("file_path", "?"))
            line_number = vuln.get("line_number", 0)
            function_name = str(vuln.get("function_name", "?"))
            cwe = str(vuln.get("cwe", "") or "")
            vuln_id = str(vuln.get("vuln_id", "?"))
            description = str(
                vuln.get("why_vulnerable")
                or vuln.get("impact")
                or vuln.get("description")
                or "Confirmed by dynamic exploitation during a VOS engagement."
            )

            md_lines = [
                f"# {adv_id} — {title}",
                "",
                f"- **Date:** {now_iso}",
                f"- **Target:** {target_name}",
                f"- **Investigation:** `{investigation_id}`",
                f"- **Severity:** {severity.upper()} (VOS assessment)",
                f"- **Affected component:** `{file_path}:{line_number}` "
                f"(function `{function_name}`)",
                f"- **Vulnerability class:** {vuln_id}" + (f" ({cwe})" if cwe else ""),
                f"- **Status:** novel — no matching CVE in the VOS knowledge base",
                "",
                "## Description",
                "",
                description[:2000],
                "",
                "## Evidence of exploitation",
                "",
            ]
            evidence = _evidence_lines(vuln)
            md_lines.extend(evidence or ["- (see engagement report for execution evidence)"])
            md_lines += [
                "",
                "## Recommended mitigation",
                "",
                "- Validate and sanitize all attacker-controlled input reaching "
                f"the affected component (`{file_path}:{line_number}`).",
                "- Apply defense-in-depth: least privilege, parameterized "
                "queries / safe APIs for the vulnerability class, and regression "
                "tests reproducing the exploit.",
                "",
                "## Disclosure",
                "",
                "This finding is novel (no CVE assigned). A filing-ready CVE "
                "Request draft is provided in `cve_request_draft.md` alongside "
                "this advisory. Real CVE IDs are assigned by CNA/NVD, not by VOS.",
                "",
                f"*Generated by VOS (VOID OF SOURCE) — attribution: Ameed Bin Waheed.*",
                "",
            ]

            md_path = out_dir / f"{adv_id}.md"
            json_path = out_dir / f"{adv_id}.json"
            record = {
                "id": adv_id,
                "title": title,
                "severity": severity,
                "vuln_id": vuln_id,
                "cwe": cwe,
                "target": target_name,
                "investigation": investigation_id,
                "file_path": file_path,
                "line_number": line_number,
                "function_name": function_name,
                "generated_at": now_iso,
                "md_path": str(md_path),
                "json_path": str(json_path),
            }
            md_path.write_text("\n".join(md_lines), encoding="utf-8")
            json_path.write_text(
                json.dumps(
                    {**record, "description": description[:2000], "evidence": evidence},
                    indent=2,
                    default=str,
                ),
                encoding="utf-8",
            )
            generated.append(record)
            draft_entries.append(
                {
                    "vos_advisory": adv_id,
                    "product": target_name,
                    "vendor": target_name,
                    "description": description[:600],
                    "vulnerability_type": cwe or vuln_id,
                    "severity": severity,
                    "affected_component": f"{file_path}:{line_number} ({function_name})",
                    "references": [str(md_path)],
                }
            )

        # CVE Request draft (one per engagement, all novel findings inside)
        draft_path = out_dir / "cve_request_draft.md"
        draft_lines = [
            "# CVE Request Draft",
            "",
            f"Prepared by VOS on {now_iso} for target **{target_name}** "
            f"(investigation `{investigation_id}`).",
            "",
            "File each entry via https://cve.mitre.org/find/request_form.html "
            "or with your CNA. VOS documents novel findings; it does not assign "
            "CVE IDs.",
            "",
        ]
        for idx, entry in enumerate(draft_entries, 1):
            draft_lines += [
                f"## {idx}. {entry['vos_advisory']} — {entry['description'][:120]}",
                "",
                f"- **Product:** {entry['product']}",
                f"- **Vendor:** {entry['vendor']}",
                f"- **Type:** {entry['vulnerability_type']}",
                f"- **Severity:** {entry['severity']}",
                f"- **Affected component:** {entry['affected_component']}",
                f"- **Description:** {entry['description']}",
                f"- **References:** {', '.join(f'`{r}`' for r in entry['references'])}",
                "",
            ]
        draft_path.write_text("\n".join(draft_lines), encoding="utf-8")

        try:
            metadata = getattr(state, "metadata", None)
            if isinstance(metadata, dict):
                metadata["advisory_draft"] = str(draft_path)
        except Exception:
            pass

        logger.info(
            f"[ADVISORIES] Generated {len(generated)} novel-finding advisories "
            f"in {out_dir} (CVE Request draft: {draft_path})"
        )
        return generated
    except Exception as exc:
        logger.warning(f"[ADVISORIES] Advisory generation failed: {exc}")
        return []
