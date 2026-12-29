"""Unit tests for the local ML knowledge layer (trainer taxonomy + scorer).

Guards the integration contract between the CVE knowledge base, the trained
models, and the pipeline: label mapping must be stable, the holdout split
must be deterministic, and scoring must degrade gracefully when models are
absent so the pipeline never depends on them to work.
"""

import vos.knowledge.ml_scorer as scorer
from vos.knowledge.model_trainer import (
    _holdout,
    map_severity,
    map_vuln_type,
)


class TestTaxonomy:
    def test_exact_cwe_labels_map_to_vos_categories(self):
        assert map_vuln_type("Cross-Site Scripting") == "xss"
        assert map_vuln_type("SQL Injection") == "sql_injection"
        assert (
            map_vuln_type(
                "Improper Neutralization of Special Elements used in an OS Command"
            )
            == "command_injection"
        )
        assert (
            map_vuln_type(
                "Improper Limitation of a Pathname to a Restricted Directory"
            )
            == "path_traversal"
        )
        assert map_vuln_type("Server-Side Request Forgery") == "ssrf"
        assert (
            map_vuln_type("Authorization Bypass Through User-Controlled Key")
            == "broken_access_control"
        )
        assert map_vuln_type("Heap-based Buffer Overflow") == "memory_corruption"

    def test_keyword_fallback_for_variants(self):
        assert (
            map_vuln_type(
                "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')"
            )
            == "xss"
        )
        assert map_vuln_type("Blind SQL Injection via crafted parameters") == "sql_injection"

    def test_unknown_and_empty_excluded(self):
        assert map_vuln_type("Unknown") is None
        assert map_vuln_type("") is None
        assert map_vuln_type(None) is None

    def test_unmappable_falls_to_other(self):
        assert map_vuln_type("Totally Distinct Novel Issue Class") == "other"

    def test_severity_normalization(self):
        assert map_severity("CRITICAL") == "critical"
        assert map_severity("medium") == "medium"
        assert map_severity("UNKNOWN") is None
        assert map_severity(None) is None


class TestHoldout:
    def test_deterministic(self):
        assert _holdout("CVE-2021-1234") == _holdout("CVE-2021-1234")

    def test_roughly_ten_percent(self):
        hits = sum(_holdout(f"CVE-{i:07d}") for i in range(20000))
        assert 1400 < hits < 2600  # ~10% with wide tolerance


class TestScorerDegradation:
    def test_no_models_available_returns_empty(self, monkeypatch):
        monkeypatch.setattr(scorer, "_cache", {"loaded": True, "models": {}, "failed": True})
        assert scorer.models_available() is False
        assert scorer.score_text("SQL injection in login") == {}
        assert scorer.score_finding({"vulnerable_code": "x"}) is None

    def test_finding_text_assembly(self):
        text = scorer.finding_text(
            {
                "vulnerable_code": "query(f'SELECT * FROM t WHERE a={x}')",
                "why_vulnerable": "string interpolation",
                "vuln_name": "sql_injection",
            }
        )
        assert "SELECT" in text
        assert "interpolation" in text
        assert "sql_injection" in text