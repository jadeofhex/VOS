"""OSV.dev dependency advisory scanner.

Complements ``dependency_matcher`` (which matches declared manifests against
the local KB's structured product/vendor fields) with authoritative advisory
data from the OSV API (https://osv.dev), which aggregates RustSec, GHSA, PYSEC
and Go advisories with exact affected-version ranges.

Methodology origin: a live Rust CLI audit (2026-12-29) — a 388-crate
Cargo.lock scan via querybatch surfaced the single advisory present
(chrono unmaintained, RUSTSEC-2026-0543) in seconds, where the local KB's
thin crates coverage had matched nothing.

Design constraints (VOS failure-path discipline):
- network failures degrade gracefully (empty findings + status), never raise;
- findings carry the same shape as ``dependency_matcher`` output so they flow
  unchanged into static_findings, reporting and ML scoring;
- lock files are preferred over manifests (exact locked versions, not
  semver requirements) — OSV range matching needs exact versions.
"""

from __future__ import annotations

import json
import logging
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

OSV_QUERY_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{id}"
BATCH_SIZE = 100
REQUEST_TIMEOUT = 30
MAX_DEPS = 5000

# ecosystem names OSV understands
_ECOSYSTEMS = {
    "cargo": "crates.io",
    "crates.io": "crates.io",
    "pypi": "PyPI",
    "go": "Go",
    "npm": "npm",
    "yarn": "npm",
    "pnpm": "npm",
    "rubygems": "RubyGems",
}


# ---------------------------------------------------------------------------
# Lock-file parsers (exact versions)
# ---------------------------------------------------------------------------

def _parse_cargo_lock(path: Path) -> list[dict]:
    """Cargo.lock: [[package]] name/version pairs (exact locked versions)."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    deps: list[dict] = []
    for m in re.finditer(
        r'\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"', text
    ):
        deps.append({
            "name": m.group(1),
            "version": m.group(2),
            "ecosystem": "cargo",
            "manifest": str(path),
        })
    return deps


def _parse_requirements_txt(path: Path) -> list[dict]:
    """requirements.txt: pinned name==version lines only."""
    deps: list[dict] = []
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith(("#", "-")):
                continue
            m = re.match(r"^([A-Za-z0-9._-]+)\s*==\s*([A-Za-z0-9._-]+)", line)
            if m:
                deps.append({
                    "name": m.group(1),
                    "version": m.group(2),
                    "ecosystem": "pypi",
                    "manifest": str(path),
                })
    except OSError:
        pass
    return deps


def _parse_go_mod(path: Path) -> list[dict]:
    """go.mod: require lines (single-line and block form), exact versions."""
    deps: list[dict] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    # single-line: require example.com/mod v1.2.3
    for m in re.finditer(r"^\s*require\s+([^\s]+)\s+(v[0-9][^\s/]*)", text, re.M):
        deps.append({
            "name": m.group(1),
            "version": m.group(2).lstrip("v"),
            "ecosystem": "go",
            "manifest": str(path),
        })
    # block form: require ( ... )
    for block in re.finditer(r"require\s*\(([^)]*)\)", text, re.S):
        for m in re.finditer(r"([^\s/]+/[^\s]+|[^\s()]+)\s+(v[0-9][^\s/]*)", block.group(1)):
            name = m.group(1)
            if name.startswith("//") or name in ("require", ")"):
                continue
            deps.append({
                "name": name,
                "version": m.group(2).lstrip("v"),
                "ecosystem": "go",
                "manifest": str(path),
            })
    # dedupe by (name, version)
    seen: set[tuple[str, str]] = set()
    out: list[dict] = []
    for d in deps:
        key = (d["name"], d["version"])
        if key not in seen:
            seen.add(key)
            out.append(d)
    return out


def _parse_package_lock(path: Path) -> list[dict]:
    """package-lock.json: lockfileVersion>=2 'packages' map or v1 'dependencies'."""
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return []
    deps: list[dict] = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        for key, meta in packages.items():
            if not key.startswith("node_modules/") or not isinstance(meta, dict):
                continue
            name = key[len("node_modules/"):]
            version = meta.get("version")
            if name and version:
                deps.append({
                    "name": name,
                    "version": version,
                    "ecosystem": "npm",
                    "manifest": str(path),
                })
        return deps
    def walk(node: Any) -> None:
        if not isinstance(node, dict):
            return
        for name, meta in node.items():
            if isinstance(meta, dict) and isinstance(meta.get("version"), str):
                deps.append({
                    "name": name,
                    "version": meta["version"],
                    "ecosystem": "npm",
                    "manifest": str(path),
                })
            if isinstance(meta, dict):
                walk(meta.get("requires") or meta.get("dependencies") or {})
    dependencies = data.get("dependencies")
    if isinstance(dependencies, dict):
        walk(dependencies)
    return deps


def parse_lock_dependencies(repo_path: Path | str, max_files: int = 24) -> list[dict]:
    """Parse every supported lock file under a repository (exact versions).

    Skips vendored/dependency trees (node_modules, vendor, .venv, target) to
    keep scans fast and avoid duplicate entries from cached copies.
    """
    root = Path(repo_path)
    if not root.is_dir():
        return []
    skip_dirs = {"node_modules", "vendor", ".venv", "venv", "target", ".git",
                 "__pycache__", "dist", "build", ".cargo"}
    found: list[Path] = []
    names = {"Cargo.lock", "requirements.txt", "go.mod", "package-lock.json"}
    for p in root.rglob("*"):
        if len(found) >= max_files:
            break
        if not p.is_file() or p.name not in names:
            continue
        if any(part in skip_dirs for part in p.relative_to(root).parts[:-1]):
            continue
        found.append(p)
    deps: list[dict] = []
    seen: set[tuple[str, str, str]] = set()
    for p in found:
        if p.name == "Cargo.lock":
            parsed = _parse_cargo_lock(p)
        elif p.name == "requirements.txt":
            parsed = _parse_requirements_txt(p)
        elif p.name == "go.mod":
            parsed = _parse_go_mod(p)
        else:
            parsed = _parse_package_lock(p)
        for d in parsed:
            key = (d["name"], d["version"], d["ecosystem"])
            if key not in seen:
                seen.add(key)
                deps.append(d)
    if len(deps) > MAX_DEPS:
        logger.warning(f"[OSV] {len(deps)} dependencies exceed cap; truncating to {MAX_DEPS}")
        deps = deps[:MAX_DEPS]
    return deps


# ---------------------------------------------------------------------------
# OSV API client
# ---------------------------------------------------------------------------

def _osv_query(deps: list[dict]) -> list[dict]:
    """POST dependency batches to OSV querybatch; return raw vuln hits.

    NOTE: the querybatch endpoint returns only ``{id, modified}`` stubs —
    full records (summary, affected ranges, aliases, severity, references)
    require individual ``/v1/vulns/{id}`` fetches, done here for each unique
    advisory id (advisory counts per scan are small). Enrichment failures
    degrade to the stub record rather than losing the hit.
    """
    queries = []
    for d in deps:
        eco = _ECOSYSTEMS.get(d.get("ecosystem", "").lower())
        if not eco:
            continue
        queries.append({
            "package": {"name": d["name"], "ecosystem": eco},
            "version": d["version"],
        })
    stubs: list[tuple[int, str]] = []
    for start in range(0, len(queries), BATCH_SIZE):
        chunk = queries[start:start + BATCH_SIZE]
        payload = json.dumps({"queries": chunk}).encode()
        req = urllib.request.Request(
            OSV_QUERY_BATCH, data=payload,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
                data = json.loads(resp.read().decode())
        except (urllib.error.URLError, OSError, json.JSONDecodeError, TimeoutError) as exc:
            logger.warning(f"[OSV] querybatch failed (chunk from {start}): {exc}")
            raise
        results = data.get("results") or []
        if len(results) != len(chunk):
            logger.warning(f"[OSV] result count mismatch: {len(results)} vs {len(chunk)}")
        for i, result in enumerate(results):
            for vuln in result.get("vulns") or []:
                vid = vuln.get("id")
                if vid:
                    stubs.append((start + i, vid))

    # Enrich unique advisory ids with full records (batch returns stubs only).
    full_records: dict[str, dict] = {}
    for _, vid in dict.fromkeys(stubs):
        url = OSV_VULN.format(id=vid)
        try:
            with urllib.request.urlopen(url, timeout=REQUEST_TIMEOUT) as resp:
                full_records[vid] = json.loads(resp.read().decode())
        except Exception as exc:
            logger.warning(f"[OSV] enrichment failed for {vid}: {exc}")
            full_records[vid] = {"id": vid}

    return [
        {"query_index": qi, "vuln": full_records.get(vid) or {"id": vid}}
        for qi, vid in stubs
    ]


def _severity_from(vuln: dict) -> str:
    sev = str(vuln.get("severity") or "").lower()
    if sev in ("critical", "high", "medium", "low"):
        return sev
    for score_entry in vuln.get("severity") or []:
        if isinstance(score_entry, dict):
            s = str(score_entry.get("score", "")).lower()
            if s in ("critical", "high", "medium", "low"):
                return s
    return "medium"


def _cwe_from(vuln: dict) -> str:
    db = vuln.get("database_specific") or {}
    cwe = db.get("cwe") or db.get("cwe_id")
    if isinstance(cwe, str) and cwe:
        return cwe if cwe.startswith("CWE-") else f"CWE-{cwe}"
    if isinstance(cwe, list) and cwe:
        return str(cwe[0])
    for affected in vuln.get("affected") or []:
        for r in affected.get("ranges") or []:
            for e in r.get("events") or []:
                pass
    aliases = vuln.get("aliases") or []
    return "CWE-1104" if not aliases else "CWE-1104"


def _finding(dep: dict, vuln: dict) -> dict:
    """OSV hit -> VOS finding shape (matches dependency_matcher output)."""
    vuln_id = vuln.get("id", "UNKNOWN")
    aliases = vuln.get("aliases") or []
    primary = next((a for a in aliases if a.startswith("CVE-")), aliases[0] if aliases else vuln_id)
    summary = (vuln.get("summary") or vuln.get("details") or "").strip()
    details = (vuln.get("details") or "").strip()
    refs = [r.get("url", "") for r in (vuln.get("references") or [])[:4] if r.get("url")]
    fixed = ""
    for affected in vuln.get("affected") or []:
        for r in affected.get("ranges") or []:
            for e in r.get("events") or []:
                if "fixed" in e:
                    fixed = str(e["fixed"])
    name = dep["name"]
    version = dep.get("version", "?")
    return {
        "id": f"FIND-OSV-{vuln_id}",
        "vuln_id": "dependency_vuln",
        "vuln_name": f"Dependency {name}@{version} — {primary}",
        "category": "supply_chain",
        "severity": _severity_from(vuln),
        "cwe": _cwe_from(vuln),
        "file_path": dep.get("manifest", ""),
        "line_number": 0,
        "function_name": "",
        "vulnerable_code": f"{name} = \"{version}\"",
        "full_function": "",
        "why_vulnerable": (
            f"Locked dependency {name}@{version} ({dep.get('ecosystem', '?')}) matches "
            f"OSV advisory {vuln_id}. {summary[:200]}"
            + (f" Fixed in {fixed}." if fixed else "")
        ),
        "security_impact": (
            summary[:300] if summary else
            "A published advisory affects this dependency; exploitability depends on "
            "how the application uses it."
        ),
        "status": "static_only",
        "confidence": 0.9,
        "exploitation_evidence": [],
        "exploit_method": "",
        "exploit_endpoint": "",
        "exploit_payload": "",
        "exploit_headers": {},
        "tags": ["dependency_vuln", "osv", dep.get("ecosystem", "")],
        "source": "osv_scanner",
        "kb_match": None,
        "related_cves": [a for a in aliases if a.startswith("CVE-")] or [primary],
        "kb_query": f"{name} {vuln_id}",
        "osv_references": refs,
    }


def scan_repository(repo_path: Path | str) -> tuple[list[dict], dict]:
    """Scan a repository's lock files against OSV.

    Returns (findings, summary). Never raises: network/API failures produce
    an empty finding list and a summary describing the degradation.
    """
    deps = parse_lock_dependencies(repo_path)
    summary: dict[str, Any] = {
        "status": "ok",
        "lock_dependencies": len(deps),
        "osv_advisories": 0,
        "scanned": 0,
    }
    if not deps:
        summary["status"] = "no_lock_files"
        return [], summary
    try:
        hits = _osv_query(deps)
    except Exception as exc:  # network degradation is expected, not fatal
        logger.warning(f"[OSV] scan degraded (API unreachable): {exc}")
        summary["status"] = "unreachable"
        summary["error"] = str(exc)[:200]
        return [], summary
    summary["scanned"] = len(deps)
    findings: list[dict] = []
    seen: set[str] = set()
    for hit in hits:
        idx = hit["query_index"]
        if idx >= len(deps):
            continue
        dep = deps[idx]
        key = f"{dep['name']}@{dep['version']}:{hit['vuln'].get('id')}"
        if key in seen:
            continue
        seen.add(key)
        findings.append(_finding(dep, hit["vuln"]))
    summary["osv_advisories"] = len(findings)
    logger.info(
        f"[OSV] {summary['scanned']} locked deps scanned, "
        f"{len(findings)} advisories"
    )
    return findings, summary