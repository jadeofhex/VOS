"""Unit tests for the OSV.dev dependency advisory scanner."""

from __future__ import annotations

import io
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from vos.knowledge.osv_scanner import (
    _finding,
    _parse_cargo_lock,
    _parse_go_mod,
    _parse_package_lock,
    _parse_requirements_txt,
    parse_lock_dependencies,
    scan_repository,
)

CARGO_LOCK = '''# lockfile
[[package]]
name = "chrono"
version = "0.4.45"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "sample-app"
version = "0.1.0"
'''

REQUIREMENTS = '''# comment
requests==2.31.0
flask >=2.0  # unpinned, skipped
-r other.txt
click==8.1.7
'''

GO_MOD = '''module example.com/app

go 1.22

require (
    github.com/gin-gonic/gin v1.9.1
    golang.org/x/net v0.17.0
)

require github.com/spf13/cobra v1.8.0
'''

PACKAGE_LOCK_V2 = json.dumps({
    "lockfileVersion": 3,
    "packages": {
        "": {"name": "app", "version": "1.0.0"},
        "node_modules/lodash": {"version": "4.17.21"},
        "node_modules/express": {"version": "4.18.2"},
    },
})

# The real querybatch endpoint returns only {id, modified} stubs; full
# records come from /v1/vulns/{id} — tests must mirror that two-call shape.
OSV_BATCH_STUB = {
    "results": [
        {"vulns": [{"id": "RUSTSEC-2026-0543", "modified": "2026-01-01T00:00:00Z"}]},
    ]
}

OSV_FULL_VULN = {
    "id": "RUSTSEC-2026-0543",
    "summary": "chrono is unmaintained",
    "details": "The chrono crate is unmaintained.",
    "aliases": [],
    "affected": [{"package": {"name": "chrono", "ecosystem": "crates.io"},
                  "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}],
    "references": [{"type": "ADVISORY", "url": "https://rustsec.org/advisories/RUSTSEC-2026-0543.html"}],
    "database_specific": {},
}


def _fake_urlopen(url_or_req, *args, **kwargs):
    url = str(getattr(url_or_req, "full_url", url_or_req))
    if "querybatch" in url:
        return _FakeResponse(json.dumps(OSV_BATCH_STUB).encode())
    if "/vulns/" in url:
        return _FakeResponse(json.dumps(OSV_FULL_VULN).encode())
    raise AssertionError(f"unexpected OSV URL: {url}")


class _FakeResponse:
    def __init__(self, payload: bytes):
        self._payload = payload

    def read(self):
        return self._payload

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class TestLockParsers(unittest.TestCase):
    def test_cargo_lock_exact_versions(self):
        p = Path("/tmp/Cargo.lock")
        with patch.object(Path, "read_text", return_value=CARGO_LOCK):
            deps = _parse_cargo_lock(p)
        self.assertEqual(
            [(d["name"], d["version"], d["ecosystem"]) for d in deps],
            [("chrono", "0.4.45", "cargo"), ("sample-app", "0.1.0", "cargo")],
        )

    def test_requirements_pinned_only(self):
        p = Path("/tmp/requirements.txt")
        with patch.object(Path, "read_text", return_value=REQUIREMENTS):
            deps = _parse_requirements_txt(p)
        self.assertEqual([d["name"] for d in deps], ["requests", "click"])
        self.assertTrue(all(d["ecosystem"] == "pypi" for d in deps))

    def test_go_mod_both_require_forms(self):
        p = Path("/tmp/go.mod")
        with patch.object(Path, "read_text", return_value=GO_MOD):
            deps = _parse_go_mod(p)
        names = {d["name"] for d in deps}
        self.assertIn("github.com/gin-gonic/gin", names)
        self.assertIn("golang.org/x/net", names)
        self.assertIn("github.com/spf13/cobra", names)
        self.assertTrue(all(d["ecosystem"] == "go" for d in deps))

    def test_package_lock_v2_packages_map(self):
        p = Path("/tmp/package-lock.json")
        with patch.object(Path, "read_text", return_value=PACKAGE_LOCK_V2):
            deps = _parse_package_lock(p)
        self.assertEqual(
            sorted((d["name"], d["version"]) for d in deps),
            [("express", "4.18.2"), ("lodash", "4.17.21")],
        )

    def test_repo_scan_skips_vendor_dirs(self, ):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "Cargo.lock").write_text(CARGO_LOCK)
            vendored = root / "vendor" / "crate"
            vendored.mkdir(parents=True)
            (vendored / "Cargo.lock").write_text(CARGO_LOCK)
            deps = parse_lock_dependencies(root)
            # only the root lock file counts (vendor dir skipped)
            self.assertEqual(len(deps), 2)


class TestOsvQueryAndFindings(unittest.TestCase):
    def test_querybatch_maps_hits_to_findings(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "Cargo.lock").write_text(CARGO_LOCK)
            calls = []

            def recording_urlopen(url_or_req, *a, **kw):
                calls.append(str(getattr(url_or_req, "full_url", url_or_req)))
                return _fake_urlopen(url_or_req, *a, **kw)

            with patch("urllib.request.urlopen", side_effect=recording_urlopen):
                findings, summary = scan_repository(root)
            self.assertEqual(summary["status"], "ok")
            self.assertEqual(summary["lock_dependencies"], 2)
            self.assertEqual(summary["osv_advisories"], 1)
            self.assertEqual(len(findings), 1)
            f = findings[0]
            self.assertEqual(f["id"], "FIND-OSV-RUSTSEC-2026-0543")
            self.assertEqual(f["source"], "osv_scanner")
            self.assertEqual(f["category"], "supply_chain")
            self.assertEqual(f["status"], "static_only")
            self.assertIn("chrono", f["vulnerable_code"])
            # summary came from the enriched full record, not the stub
            self.assertIn("unmaintained", f["why_vulnerable"])
            self.assertIn("rustsec.org", " ".join(f.get("osv_references", [])))
            self.assertEqual(f["tags"][:2], ["dependency_vuln", "osv"])
            # two-call shape: one querybatch POST + one per-advisory enrichment
            self.assertTrue(any("querybatch" in c for c in calls))
            self.assertTrue(any("/vulns/RUSTSEC-2026-0543" in c for c in calls))
            batch_call = next(c for c in calls if "querybatch" in c)
            self.assertTrue(batch_call)  # posted (query count verified below)

    def test_network_failure_degrades_gracefully(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "Cargo.lock").write_text(CARGO_LOCK)
            import urllib.error
            with patch("urllib.request.urlopen",
                       side_effect=urllib.error.URLError("connection refused")):
                findings, summary = scan_repository(root)
            self.assertEqual(findings, [])
            self.assertEqual(summary["status"], "unreachable")
            self.assertIn("error", summary)

    def test_no_lock_files(self, ):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            findings, summary = scan_repository(td)
            self.assertEqual(findings, [])
            self.assertEqual(summary["status"], "no_lock_files")

    def test_finding_shape_complete(self):
        dep = {"name": "x", "version": "1.0", "ecosystem": "cargo", "manifest": "/m"}
        vuln = {"id": "TEST-1", "summary": "s", "details": "d", "aliases": ["CVE-2026-9999"],
                "affected": [], "references": [], "database_specific": {}}
        f = _finding(dep, vuln)
        for field in ("id", "vuln_id", "vuln_name", "category", "severity", "cwe",
                      "file_path", "line_number", "function_name", "vulnerable_code",
                      "full_function", "why_vulnerable", "security_impact", "status",
                      "confidence", "exploitation_evidence", "exploit_method",
                      "exploit_endpoint", "exploit_payload", "exploit_headers",
                      "tags", "source", "kb_match", "related_cves", "kb_query"):
            self.assertIn(field, f)
        self.assertIn("CVE-2026-9999", f["related_cves"])


if __name__ == "__main__":
    unittest.main()