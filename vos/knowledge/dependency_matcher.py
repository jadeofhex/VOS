"""Dependency CVE matching — supply-chain assessment against the KB.

Parses project manifests (Cargo.toml, requirements.txt, package.json,
go.mod) and matches dependency names against the knowledge base's
STRUCTURED product/vendor fields — high precision by design: prose-only
description mentions are NOT reported (they drown real signal in noise;
the KB's description coverage of ecosystems like crates.io is thin, and
this module says so honestly rather than manufacturing hits).

Findings are shaped like other static leads (status "static_only") so
they flow through the normal pipeline: ML scoring, exploit reasoning,
FP confirmor, dynamic confirmation.
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)

MAX_MATCHES_PER_DEP = 3


# =============================================================================
# Manifest parsing
# =============================================================================

def _parse_cargo_toml(path: Path) -> list[dict]:
    """Parse [dependencies] and [workspace.dependencies] from Cargo.toml."""
    deps: list[dict] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return deps
    in_deps = False
    section_re = re.compile(r"^\s*\[([^\]]+)\]\s*$")
    dep_re = re.compile(r'^([A-Za-z0-9_\-]+)\s*=\s*(?:"([^"]+)"|\{\s*version\s*=\s*"([^"]+)"|workspace\s*=\s*true)')
    for raw in text.splitlines():
        line = raw.strip()
        section = section_re.match(raw)
        if section:
            in_deps = section.group(1).strip() in (
                "dependencies", "workspace.dependencies",
            )
            continue
        if not in_deps or line.startswith("#") or not line:
            continue
        match = dep_re.match(line)
        if match:
            name = match.group(1)
            version = match.group(2) or match.group(3) or "workspace"
            deps.append({"name": name, "version": str(version), "ecosystem": "cargo"})
    return deps


def _parse_requirements(path: Path) -> list[dict]:
    deps: list[dict] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return deps
    req_re = re.compile(r"^\s*([A-Za-z0-9._\-]+)\s*(?:==|>=|~=)\s*([^\s;#]+)")
    for line in text.splitlines():
        match = req_re.match(line)
        if match:
            deps.append({
                "name": match.group(1),
                "version": match.group(2),
                "ecosystem": "pypi",
            })
    return deps


def _parse_package_json(path: Path) -> list[dict]:
    deps: list[dict] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, ValueError):
        return deps
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, version in (data.get(section) or {}).items():
            deps.append({
                "name": str(name),
                "version": str(version).lstrip("^~>=< "),
                "ecosystem": "npm",
            })
    return deps


def _parse_go_mod(path: Path) -> list[dict]:
    deps: list[dict] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return deps
    require_re = re.compile(r"^\s*([^\s]+)\s+(v[0-9][^\s]*)")
    in_require = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        if line.startswith("require "):
            match = require_re.match(line[len("require "):])
            if match:
                deps.append({"name": match.group(1), "version": match.group(2), "ecosystem": "go"})
            continue
        if in_require:
            match = require_re.match(line)
            if match:
                deps.append({"name": match.group(1), "version": match.group(2), "ecosystem": "go"})
    return deps


MANIFEST_READERS = {
    "Cargo.toml": _parse_cargo_toml,
    "requirements.txt": _parse_requirements,
    "package.json": _parse_package_json,
    "go.mod": _parse_go_mod,
}


def parse_dependencies(repo_path: Path | str, max_manifests: int = 12) -> list[dict]:
    """Parse all dependency manifests in the repo (bounded walk)."""
    repo = Path(repo_path)
    deps: list[dict] = []
    seen_files = 0
    try:
        for path in repo.rglob("*"):
            if seen_files >= max_manifests:
                break
            try:
                if not path.is_file():
                    continue
                parts_lower = {p.lower() for p in path.parts}
                if parts_lower & {"node_modules", ".git", "target", "dist", "build", "vendor"}:
                    continue
                reader = MANIFEST_READERS.get(path.name)
                if not reader:
                    continue
                for dep in reader(path):
                    dep["manifest"] = str(path)
                    deps.append(dep)
                seen_files += 1
            except OSError:
                continue
    except OSError:
        pass
    # Dedupe by name+version
    unique: dict[tuple, dict] = {}
    for dep in deps:
        unique.setdefault((dep["name"].lower(), dep["version"]), dep)
    return list(unique.values())


# =============================================================================
# KB matching (structured product/vendor fields only — high precision)
# =============================================================================

def _split_products(value: Any) -> list[str]:
    text = str(value or "")
    parts = re.split(r"[;,|]\s*", text)
    return [p.strip().lower() for p in parts if p.strip()]


def _token_matches(token: str, name_lower: str) -> bool:
    """Discrete single-token product/vendor match — high precision.

    Prose phrases are rejected (whitespace never occurs in real
    package-ecosystem product fields); a WordPress plugin named
    "Export any WordPress data to XML/CSV" must NOT match the crate
    "csv" — its trailing "/CSV" segment is coincidence, not identity.
    """
    if not token or " " in token:
        return False
    # Segment-identity only: exact token, or the last "/"-segment equals the
    # name. Prefix rules (name + "-") were removed — they mis-match adjacent
    # packages ("csv" would hit "csv-parser"); this module trades recall for
    # precision because KB product coverage of package ecosystems is thin.
    return (
        token == name_lower
        or token.endswith("/" + name_lower)
        or token.split("/")[-1] == name_lower
    )


def match_dependencies(
    deps: list[dict],
    cve_db: Any,
    max_matches_per_dep: int = MAX_MATCHES_PER_DEP,
) -> list[dict]:
    """Match parsed dependencies against CVE KB product/vendor fields.

    Returns finding-shaped dicts ready for state.static_findings. Empty
    list when nothing structured matches — honest low-recall beats
    manufactured prose hits.
    """
    if not deps or cve_db is None:
        return []
    findings: list[dict] = []
    import sqlite3

    db_path = getattr(cve_db, "db_path", None)
    if db_path is None or not Path(db_path).exists():
        return []

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        for dep in deps:
            name = dep["name"]
            name_lower = name.lower()
            try:
                rows = conn.execute(
                    "SELECT cve_id, severity, cwes, products, vendors, versions, description "
                    "FROM cve_entries WHERE products LIKE ? COLLATE NOCASE "
                    "OR vendors LIKE ? COLLATE NOCASE LIMIT ?",
                    (f"%{name}%", f"%{name}%", 8),
                ).fetchall()
            except sqlite3.Error as exc:
                logger.debug(f"[DEP-MATCH] query failed for {name}: {exc}")
                continue

            matched = 0
            for cve_id, severity, cwes, products, vendors, versions, description in rows:
                # High-precision filter: the dependency name must appear as a
                # DISCRETE, single-token product/vendor entry. Prose phrases
                # (e.g. a WordPress plugin named "Export any WordPress data
                # to XML/CSV") are rejected — whitespace never occurs in real
                # package-ecosystem product fields, and their trailing words
                # caused a false match on "csv".
                tokens = _split_products(products) + _split_products(vendors)
                if not any(_token_matches(token, name_lower) for token in tokens):
                    continue
                matched += 1
                findings.append({
                    "id": f"FIND-DEP-{cve_id}",
                    "vuln_id": "dependency_vuln",
                    "vuln_name": f"Dependency {name}@{dep.get('version', '?')} — {cve_id}",
                    "category": "supply_chain",
                    "severity": (
                        str(severity or "").lower()
                        if str(severity or "").lower() in ("critical", "high", "medium", "low", "info")
                        else "medium"
                    ),
                    "cwe": str(cwes or "").split(";")[0].strip() if cwes else "CWE-1104",
                    "file_path": dep.get("manifest", ""),
                    "line_number": 0,
                    "function_name": "",
                    "vulnerable_code": f"{name} = \"{dep.get('version', '?')}\"",
                    "full_function": "",
                    "why_vulnerable": (
                        f"Dependency {name}@{dep.get('version', '?')} ({dep.get('ecosystem', '?')}) "
                        f"matches {cve_id} in the knowledge base product/vendor fields. "
                        f"KB description: {str(description or '')[:300]}"
                    ),
                    "security_impact": (
                        "A known vulnerability exists in a declared dependency; "
                        "exploitability depends on how the application uses it."
                    ),
                    "status": "static_only",
                    "confidence": 0.75,
                    "exploitation_evidence": [],
                    "exploit_method": "",
                    "exploit_endpoint": "",
                    "exploit_payload": "",
                    "exploit_headers": {},
                    "tags": ["dependency_vuln", dep.get("ecosystem", "")],
                    "source": "dependency_matcher",
                    "kb_match": None,
                    "related_cves": [cve_id],
                    "kb_query": f"{name} {cve_id}",
                })
                if matched >= max_matches_per_dep:
                    break
    finally:
        conn.close()

    logger.info(
        f"[DEP-MATCH] {len(deps)} dependencies parsed, "
        f"{len(findings)} structured CVE matches"
    )
    return findings