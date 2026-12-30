"""CVE-style advisory generation for novel confirmed findings."""

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from vos.knowledge.advisories import generate_advisories


def _state(confirmed):
    return SimpleNamespace(
        confirmed_vulnerabilities=confirmed,
        target_name="tgt",
        target_path="/tmp/tgt",
        investigation_id="inv-test",
        metadata={},
    )


class TestAdvisories(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out = Path(self.tmp.name) / "adv"

    def test_novel_confirmed_finding_gets_advisory(self):
        state = _state([{
            "vuln_id": "custom_sqli",
            "severity": "critical",
            "file_path": "app/db.py",
            "line_number": 12,
            "function_name": "get_user",
            "why_vulnerable": "string concatenation into SQL query",
            "exploitation_evidence": ["ran exploit, dumped users table"],
            "exploit": {"method": "GET", "endpoint": "/user?id=", "payload": "'"},
        }])
        advisories = generate_advisories(state, self.out)
        self.assertEqual(len(advisories), 1)
        adv = advisories[0]
        self.assertTrue(adv["id"].startswith("VOS-ADV-"))
        md = Path(adv["md_path"]).read_text(encoding="utf-8")
        self.assertIn(adv["id"], md)
        self.assertIn("get_user", md)
        self.assertIn("dumped users table", md)
        data = json.loads(Path(adv["json_path"]).read_text(encoding="utf-8"))
        self.assertEqual(data["severity"], "critical")
        self.assertEqual(data["function_name"], "get_user")
        # CVE Request draft written and registered on state
        self.assertIn("advisory_draft", state.metadata)
        self.assertTrue(Path(state.metadata["advisory_draft"]).exists())
        draft = Path(state.metadata["advisory_draft"]).read_text(encoding="utf-8")
        self.assertIn(adv["id"], draft)

    def test_cve_matched_finding_is_skipped(self):
        state = _state([{
            "vuln_id": "known_thing",
            "severity": "high",
            "related_cves": ["CVE-2020-1234"],
        }])
        self.assertEqual(generate_advisories(state, self.out), [])
        self.assertFalse(self.out.exists() or list(self.out.glob("*")))

    def test_sequential_ids_for_multiple_novels(self):
        state = _state([
            {"vuln_id": "novel_a", "severity": "high"},
            {"vuln_id": "novel_b", "severity": "low"},
        ])
        advisories = generate_advisories(state, self.out)
        self.assertEqual(len(advisories), 2)
        ids = [a["id"] for a in advisories]
        self.assertNotEqual(ids[0], ids[1])
        self.assertTrue(ids[0].endswith("0001"))
        self.assertTrue(ids[1].endswith("0002"))

    def test_no_confirmed_findings_is_clean(self):
        self.assertEqual(generate_advisories(_state([]), self.out), [])

    def test_ml_assessment_severity_wins(self):
        state = _state([{
            "vuln_id": "ml_case",
            "severity": "medium",
            "ml_assessment": {"severity": "critical"},
        }])
        advisories = generate_advisories(state, self.out)
        self.assertEqual(advisories[0]["severity"], "critical")


if __name__ == "__main__":
    unittest.main()
