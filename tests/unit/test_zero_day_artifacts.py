"""Unit tests for zero-day exploit artifact persistence.

The saver is the difference between an exploit that evaporates with the
process and one that survives on disk with a documented location. These
tests guard: per-variant files, execution records with statuses, KB variant
files, the INDEX/bundle manifests, and the empty-nothing contract.
"""

import json
from types import SimpleNamespace

from vos.god_mode import save_zero_day_artifacts


def _state(metadata: dict, inv_id: str = "inv-test") -> SimpleNamespace:
    return SimpleNamespace(metadata=metadata, investigation_id=inv_id)


CRAFTED = [
    {
        "title": "Zero-royalty buy via tautological constraint",
        "technique": "buy_amount=0 passes the self-comparing constraint",
        "novelty": "novel variant of the tautology, not a CVE copy",
        "expected_result": "seller paid full amount, royalty=0",
        "buy_amount_variant": 0,
        "finding_id": "FIND-1",
        "attack_scenario": ["list at 2 SOL", "buy with amount 0", "observe distribution"],
        "source": "ai_zero_day",
    }
]

RESULTS = [
    {
        "test_filename": "vos_zd_001.test.ts",
        "technique": "zero-royalty buy",
        "buy_amount": 0,
        "status": "passed",
        "confirmed": True,
        "exit_code": 0,
        "duration_seconds": 12.3,
        "poc_artifact": "/tmp/reports/poc/inv-test/vos_zd_001.test.ts",
        "test_command": "ts-mocha vos_zd_001.test.ts",
        "output_preview": "1 passing",
        "poc_evidence": {"royaltyBasisPoints": 1000, "royaltyDelta": 0},
        "evidence": ["royalty delta 0 with buy_amount=0"],
        "error": "",
    }
]

KB_VARIANTS = [
    {"finding_id": "FIND-1", "vuln_id": "tautological_constraint", "variants": ["buy=0", "buy=1"]}
]


class TestSaver:
    def test_saves_all_artifact_kinds(self, tmp_path):
        poc_dir = tmp_path / "poc" / "inv-test" / "zeroday"
        state = _state({
            "zero_day_exploits": CRAFTED,
            "zero_day_results": RESULTS,
            "zeroday": KB_VARIANTS,
        })
        result = save_zero_day_artifacts(state, poc_dir)

        assert result["directory"] == str(poc_dir)
        files = result["files"]
        assert any("vos_zeroday_01_" in f for f in files)      # crafted variant
        assert any("vos_zeroday_exec_01_" in f for f in files)  # execution record
        assert any("kb_variants" in f for f in files)           # KB payloads
        assert any(f.endswith("INDEX.md") for f in files)
        assert any(f.endswith("bundle.json") for f in files)
        for f in files:
            from pathlib import Path
            assert Path(f).exists(), f"missing artifact file: {f}"

    def test_crafted_variant_content(self, tmp_path):
        state = _state({"zero_day_exploits": CRAFTED})
        result = save_zero_day_artifacts(state, tmp_path)
        variant_file = list(result["by_variant"].values())[0]
        content = open(variant_file, encoding="utf-8").read()
        assert "Zero-royalty buy via tautological constraint" in content
        assert "buy_amount=0 passes" in content
        assert "1. list at 2 SOL" in content

    def test_execution_record_marks_working_exploits(self, tmp_path):
        state = _state({"zero_day_results": RESULTS})
        result = save_zero_day_artifacts(state, tmp_path)
        ex = result["by_execution"][0]
        assert "CONFIRMED (working" in ex["status"]
        content = open(ex["file"], encoding="utf-8").read()
        assert "vos_zd_001.test.ts" in content
        assert "royaltyDelta" in content          # PoC evidence embedded
        assert "1 passing" in content             # output preview embedded
        assert ex["poc_artifact"].endswith("vos_zd_001.test.ts")

    def test_bundle_json_is_valid(self, tmp_path):
        state = _state({
            "zero_day_exploits": CRAFTED,
            "zero_day_results": RESULTS,
        })
        result = save_zero_day_artifacts(state, tmp_path)
        bundle_path = [f for f in result["files"] if f.endswith("bundle.json")][0]
        bundle = json.loads(open(bundle_path, encoding="utf-8").read())
        assert bundle["investigation"] == "inv-test"
        assert len(bundle["crafted"]) == 1
        assert len(bundle["executions"]) == 1
        assert bundle["by_variant"] == result["by_variant"]

    def test_nothing_to_save_returns_empty_and_creates_nothing(self, tmp_path):
        poc_dir = tmp_path / "poc" / "inv-empty"
        state = _state({})
        result = save_zero_day_artifacts(state, poc_dir)
        assert result == {}
        assert not poc_dir.exists()

    def test_save_failure_does_not_propagate(self, tmp_path):
        # Unwritable directory (permission error) must not crash reporting.
        bad_dir = tmp_path / "denied"
        bad_dir.mkdir()
        bad_dir.chmod(0o555)
        state = _state({"zero_day_exploits": CRAFTED})
        try:
            # mkdir inside a read-only dir raises; caller guards with try/except
            # — verify the function surfaces the error rather than swallowing
            # silently into a broken map.
            try:
                save_zero_day_artifacts(state, bad_dir / "sub")
                raised = False
            except OSError:
                raised = True
            assert raised, "expected OSError from unwritable dir (caller guards)"
        finally:
            bad_dir.chmod(0o755)