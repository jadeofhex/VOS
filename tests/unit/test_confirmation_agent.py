"""Unit tests for the exploit-to-confirmation agent.

Guards the verdict parsing, harness selection, and template instantiation
contract — the pieces that decide whether a lead is CONFIRMED, DISMISSED,
or honestly UNTESTED. No subprocesses: harness execution is exercised by
real CLI engagements, these tests guard the decision logic.
"""

from pathlib import Path

import pytest

from vos.agents.confirmation_agent import (
    STATUS_CONFIRMED,
    STATUS_DISMISSED,
    STATUS_UNTESTED,
    _instantiate_template,
    _module_import_path,
    _parse_output,
    confirm_lead,
    harness_for_lead,
    is_go_module,
    select_leads_for_confirmation,
)

SAMPLE_IMPORT = "github.com/example/target/v1/internal/backup"


@pytest.fixture
def go_module(tmp_path):
    (tmp_path / "go.mod").write_text(
        "module github.com/example/target/v1\n\ngo 1.26.0\n", encoding="utf-8"
    )
    return tmp_path


class TestOutputParsing:
    def test_confirmed_marker_with_artifact(self):
        out = (
            "VOS_POC_SANITY_OK benign marker at /tmp/x/a/b/vos-poc/backup_ids/benign-id-123\n"
            "VOS_POC_WRITE_ERR: <nil>\n"
            "VOS_POC_CONFIRMED escape_artifact=/tmp/vospoc-escaped size=0 write_err=<nil>\n"
        )
        parsed = _parse_output(out)
        assert parsed["confirmed"] is True
        assert parsed["escape_artifact"] == "/tmp/vospoc-escaped"

    def test_dismissed_marker(self):
        out = (
            "VOS_POC_SANITY_OK benign marker at /tmp/x\n"
            "VOS_POC_NOT_EXPLOITABLE no artifact observed outside the sandbox\n"
        )
        parsed = _parse_output(out)
        assert parsed["dismissed"] is True
        assert parsed["confirmed"] is False

    def test_no_markers(self):
        parsed = _parse_output("build failed: syntax error")
        assert parsed["confirmed"] is False
        assert parsed["dismissed"] is False

    def test_empty_output(self):
        assert _parse_output("")["confirmed"] is False


class TestModuleResolution:
    def test_extracts_module_and_derives_import(self, go_module):
        assert _module_import_path(go_module) == SAMPLE_IMPORT

    def test_missing_go_mod(self, tmp_path):
        assert _module_import_path(tmp_path) is None
        assert is_go_module(tmp_path) is False

    def test_is_go_module(self, go_module):
        assert is_go_module(go_module) is True


class TestTemplateInstantiation:
    def test_renders_dot_import_and_preserves_braces(self, go_module):
        source = _instantiate_template(go_module)
        assert source is not None
        assert f'. "{SAMPLE_IMPORT}"' in source
        # Go struct-literal braces survive instantiation verbatim
        # (regression: str.format would have choked on them)
        assert '&WriteBackupIDRequest{PathPrefix: "vos-poc"' in source
        assert "VOS_POC_CONFIRMED" in source

    def test_no_go_mod_returns_none(self, tmp_path):
        assert _instantiate_template(tmp_path) is None


class TestHarnessSelection:
    def _lead(self, **overrides):
        lead = {
            "id": "FIND-1",
            "vuln_id": "path_traversal",
            "severity": "high",
            "file_path": "/repo/internal/backup/backup.go",
            "line_number": 493,
            "vulnerable_code": 'key := filepath.Join(req.PathPrefix, backupIDPrefix, req.BackupID)',
            "full_function": "",
            "why_vulnerable": "",
            "status": "test_pending",
            "exploitation_evidence": [],
            "http_response": {},
        }
        lead.update(overrides)
        return lead

    def test_matching_lead_selects_harness(self, go_module):
        assert harness_for_lead(self._lead(), go_module) == "go_module_sink_path_write"

    def test_non_go_target_rejected(self, tmp_path):
        assert harness_for_lead(self._lead(), tmp_path) is None

    def test_wrong_vuln_type_rejected(self, go_module):
        assert harness_for_lead(self._lead(vuln_id="xss"), go_module) is None

    def test_no_join_rejected(self, go_module):
        lead = self._lead(vulnerable_code="somethingElse(req.x)", full_function="")
        assert harness_for_lead(lead, go_module) is None

    def test_select_skips_confirmed_and_dynamic(self, go_module):
        leads = [
            self._lead(id="A", status="confirmed"),
            self._lead(id="B", exploitation_evidence=["HTTP 200 token"]),
            self._lead(id="C", http_response={"status_code": 200}),
            self._lead(id="D", severity="critical"),
            self._lead(id="E", severity="high"),
        ]
        selected = select_leads_for_confirmation(leads, go_module, max_confirmations=2)
        assert [s["id"] for s in selected] == ["D", "E"]  # severity-ranked, cap honored

    def test_select_empty(self, go_module):
        assert select_leads_for_confirmation([], go_module) == []


class TestConfirmLeadNoHarness:
    def test_untested_without_harness(self, tmp_path):
        import asyncio

        lead = {"id": "FIND-X", "vuln_id": "xss", "file_path": "/x", "line_number": 1}
        verdict = asyncio.run(confirm_lead(lead, tmp_path))
        assert verdict["status"] == STATUS_UNTESTED
        assert "no confirmation harness" in verdict["reason"]

    def test_statuses_are_distinct(self):
        assert len({STATUS_CONFIRMED, STATUS_DISMISSED, STATUS_UNTESTED}) == 3