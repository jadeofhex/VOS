"""Unit tests for the hostile-backend dynamic probe."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
import urllib.request
from pathlib import Path

from vos.agents.hostile_probe import (
    MockBackend,
    classify_output,
    discover_seams,
    resolve_binary,
    run_probe,
    format_report,
)

RUST_SOURCE = '''
use std::env;
pub const API_ROOT: Option<&str> = option_env!("EXAMPLE_API_ROOT");
fn main() {
    let root = env::var("EXAMPLE_API_ROOT").ok();
    let path = std::env::var("PATH").ok();
    let _ = (root, path);
}
'''

PY_SOURCE = '''
import os
api = os.environ.get("MY_API_ROOT", "")
os.environ["HOME"]
'''


class TestSeamDiscovery(unittest.TestCase):
    def test_discovers_env_and_config_seams(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src").mkdir()
            (root / "src" / "main.rs").write_text(RUST_SOURCE)
            (root / "py_mod.py").write_text(PY_SOURCE)
            (root / "config.json").write_text('{"api_root": "https://example"}')
            seams = discover_seams(root)
            keys = {(s["kind"], s["key"]) for s in seams}
            self.assertIn(("env", "EXAMPLE_API_ROOT"), keys)
            self.assertIn(("env", "MY_API_ROOT"), keys)
            self.assertIn(("config", "api_root"), keys)
            # PATH and HOME are blocklisted / not endpoint-like
            self.assertNotIn(("env", "PATH"), keys)
            self.assertNotIn(("env", "HOME"), keys)

    def test_skips_vendor_dirs(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vend = root / "target" / "debug"
            vend.mkdir(parents=True)
            (vend / "main.rs").write_text(RUST_SOURCE)
            self.assertEqual(discover_seams(root), [])


class TestMockBackend(unittest.TestCase):
    def test_terminal_injection_mode_returns_osc52_envelope(self):
        import urllib.error
        with MockBackend(mode="terminal_injection") as mock:
            try:
                resp = urllib.request.urlopen(mock.url + "/orders", timeout=5)
                code, raw = resp.status, resp.read()
            except urllib.error.HTTPError as exc:  # hostile API answers 4xx
                code, raw = exc.code, exc.read()
            self.assertEqual(code, 400)
            body = json.loads(raw.decode())
            self.assertEqual(body["status"], "error")
            self.assertIn("\x1b]52;c;", body["message"])
            self.assertIn("\x1b[1;31m", body["message"])

    def test_normal_mode_envelope(self):
        with MockBackend(mode="normal") as mock:
            with urllib.request.urlopen(mock.url + "/x", timeout=5) as resp:
                body = json.loads(resp.read().decode())
            self.assertEqual(body["status"], "success")

    def test_huge_body_size(self):
        with MockBackend(mode="huge_body", huge_mb=1) as mock:
            with urllib.request.urlopen(mock.url + "/big", timeout=30) as resp:
                data = resp.read()
            self.assertEqual(len(data), 1024 * 1024)

    def test_malformed_json_mode(self):
        with MockBackend(mode="malformed_json") as mock:
            with urllib.request.urlopen(mock.url + "/x", timeout=5) as resp:
                raw = resp.read()
            with self.assertRaises(json.JSONDecodeError):
                json.loads(raw)

    def test_requests_are_logged_with_masked_auth(self):
        with MockBackend(mode="normal") as mock:
            req = urllib.request.Request(mock.url + "/orders",
                                         headers={"Authorization": "token KEY:SECRET"})
            urllib.request.urlopen(req, timeout=5).read()
            log = mock.requests
            self.assertTrue(any("/orders" in e for e in log))
            self.assertFalse(any("SECRET" in e for e in log))


class TestClassification(unittest.TestCase):
    def test_raw_escapes_leak(self):
        raw = b"error: \x1b]52;c;ABC\x07 done"
        c = classify_output(raw, 1, "terminal_injection")
        self.assertEqual(c["verdict"], "LEAKED_RAW_ESCAPES")
        self.assertTrue(c["osc52"])

    def test_json_escaped_leak(self):
        raw = b'{"message": "\\u001b]52;c;ABC\\u0007 x"}'
        c = classify_output(raw, 0, "terminal_injection")
        self.assertEqual(c["verdict"], "LEAKED_JSON_ESCAPED")
        self.assertTrue(c["json_escaped_escapes"])

    def test_partial_sanitization_residue(self):
        raw = b"error:  ]52;c;ABC  session failed"
        c = classify_output(raw, 1, "terminal_injection")
        self.assertEqual(c["verdict"], "PARTIALLY_SANITIZED")
        self.assertFalse(c["raw_escapes"])

    def test_sanitized_clean(self):
        c = classify_output(b"error: generic failure", 1, "terminal_injection")
        self.assertEqual(c["verdict"], "SANITIZED")

    def test_crash_detection(self):
        c = classify_output(b"thread 'main' panicked at src/x.rs", 101, "type_confusion")
        self.assertEqual(c["verdict"], "CRASHED")
        self.assertTrue(c["panic"])

    def test_graceful_vs_accepted(self):
        self.assertEqual(classify_output(b"err", 1, "malformed_json")["verdict"], "GRACEFUL_ERROR")
        self.assertEqual(classify_output(b"ok", 0, "huge_integers")["verdict"], "ACCEPTED")


class TestBinaryResolution(unittest.TestCase):
    def test_explicit_binary(self):
        with tempfile.NamedTemporaryFile(suffix=".sh", delete=False) as f:
            f.write(b"#!/bin/sh\nexit 0\n")
            path = f.name
        os.chmod(path, 0o755)
        try:
            self.assertEqual(resolve_binary("/nonexistent", path), Path(path))
        finally:
            os.unlink(path)

    def test_cargo_convention(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "Cargo.toml").write_text('[package]\nname = "myapp"\nversion = "0.1.0"\n')
            binpath = root / "target" / "debug" / "myapp"
            binpath.parent.mkdir(parents=True)
            binpath.write_bytes(b"\x7fELF")
            os.chmod(binpath, 0o755)
            self.assertEqual(resolve_binary(root), binpath)

    def test_none_when_missing(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertIsNone(resolve_binary(td))


class TestRunProbeEndToEnd(unittest.TestCase):
    def _make_repo(self, td: str) -> tuple[Path, Path]:
        root = Path(td)
        (root / "src").mkdir()
        (root / "src" / "main.rs").write_text(
            'fn main() { let _ = std::env::var("EXAMPLE_API_ROOT"); }\n'
        )
        (root / "Cargo.toml").write_text('[package]\nname = "probee"\nversion = "0.1.0"\n')
        # deterministic "binary": prints whatever the mock API returns
        script = root / "fake-cli"
        script.write_text('#!/bin/sh\ncurl -s "$EXAMPLE_API_ROOT/orders"\n')
        script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        return root, script

    def test_probe_classifies_json_escape_leak(self):
        with tempfile.TemporaryDirectory() as td:
            root, script = self._make_repo(td)
            probe = run_probe(
                root, [["orders", "list"]], modes=("terminal_injection",),
                binary=str(script), timeout=15,
            )
            self.assertEqual(probe["errors"], [])
            self.assertEqual(len(probe["results"]), 1)
            r = probe["results"][0]
            self.assertEqual(r["mode"], "terminal_injection")
            # mock serializes ESC as \u001b inside JSON; curl echoes the raw
            # JSON text -> the probe must classify it as a JSON-escaped leak
            self.assertEqual(r["verdict"], "LEAKED_JSON_ESCAPED")
            self.assertGreater(r["output_bytes"], 0)
            self.assertEqual(r["mock_requests"], 1)

    def test_probe_huge_body_reports_rss(self):
        with tempfile.TemporaryDirectory() as td:
            root, script = self._make_repo(td)
            script.write_text('#!/bin/sh\ncurl -s -o /dev/null -w "%{http_code}" "$KITE_API_ROOT/x"\n')
            probe = run_probe(
                root, [["x"]], modes=("huge_body",),
                binary=str(script), timeout=20, huge_mb=2,
            )
            r = probe["results"][0]
            self.assertIn(r["verdict"], ("COMPLETED", "ERROR_EXIT", "CRASHED"))
            self.assertGreaterEqual(r["peak_rss_kb"], 0)

    def test_probe_no_binary_degrades(self):
        with tempfile.TemporaryDirectory() as td:
            probe = run_probe(td, [["x"]], modes=("normal",))
            self.assertEqual(probe["results"], [])
            self.assertTrue(any("binary" in e for e in probe["errors"]))

    def test_report_renders(self):
        with tempfile.TemporaryDirectory() as td:
            root, script = self._make_repo(td)
            probe = run_probe(
                root, [["orders"]], modes=("terminal_injection",),
                binary=str(script), timeout=15,
            )
            report = format_report(probe, target_name="probee")
            self.assertIn("Hostile Backend Probe", report)
            self.assertIn("LEAK", report)
            self.assertIn("EXAMPLE_API_ROOT", report)


if __name__ == "__main__":
    unittest.main()