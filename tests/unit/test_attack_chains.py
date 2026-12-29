"""Unit tests for kill-chain assembly from confirmed findings.

Chains must be evidence-grounded: only dynamically confirmed findings with
recognizable evidence become links, a chain needs 2+ distinct roles, and the
gap analysis must name what is still missing.
"""

from vos.agents.attack_chains import build_attack_chains, classify_link


def _finding(vuln_id: str, evidence: list[str], severity: str = "high", **kw) -> dict:
    return {
        "vuln_id": vuln_id,
        "vuln_name": vuln_id.replace("_", " ").title(),
        "severity": severity,
        "confidence": kw.get("confidence", 0.9),
        "file_path": kw.get("file_path", f"/repo/routes/{vuln_id}.ts"),
        "line_number": kw.get("line_number", 10),
        "exploitation_evidence": evidence,
        "http_response": kw.get("http_response", {}),
        "why_vulnerable": kw.get("why_vulnerable", ""),
    }


AUTH_BYPASS = _finding(
    "sql_injection",
    ["SQL injection authentication bypass - HTTP 200 returned an authentication token"],
    severity="critical",
    http_response={"body_preview": '{"authentication":{"token":"eyJ...","role":"admin"}}'},
)
RCE = _finding(
    "command_injection",
    ["Command injection confirmed - os command output observed in response"],
    severity="critical",
)
EXFIL = _finding(
    "path_traversal",
    ["Path traversal - file disclosure of /etc/passwd contents observed"],
)


class TestClassifyLink:
    def test_evidence_markers_win(self):
        assert classify_link(AUTH_BYPASS) == "initial_access"
        assert classify_link(RCE) == "execution"
        assert classify_link(EXFIL) == "data_exfil"

    def test_type_fallback(self):
        f = _finding("xss", ["reflected script in search box"])
        # 'xss' marker matches client_side
        assert classify_link(f) == "client_side"

    def test_no_evidence_no_role(self):
        assert classify_link({"vuln_id": "", "why_vulnerable": ""}) is None


class TestBuildAttackChains:
    def test_two_roles_produce_one_chain(self):
        chains = build_attack_chains([AUTH_BYPASS, RCE])
        assert len(chains) == 1
        chain = chains[0]
        assert set(chain["roles"]) >= {"initial_access", "execution"}
        assert chain["combined_severity"] == "critical"
        assert len(chain["links"]) == 2
        # execution present -> no execution gap; access present -> no access gap
        assert not any("entry point" in g for g in chain["evidence_gaps"])
        assert any("exfiltration" in g for g in chain["evidence_gaps"])

    def test_single_role_produces_no_chain(self):
        assert build_attack_chains([AUTH_BYPASS]) == []

    def test_three_role_chain_orders_and_flags_gaps(self):
        chains = build_attack_chains([AUTH_BYPASS, RCE, EXFIL])
        assert len(chains) == 1
        chain = chains[0]
        assert chain["roles"] == ["initial_access", "execution", "data_exfil"]
        # access + execution + exfil demonstrated -> only the privilege gap remains
        assert any("privilege" in g for g in chain["evidence_gaps"])
        assert not any("exfiltration" in g for g in chain["evidence_gaps"])
        assert not any("execution vector" in g for g in chain["evidence_gaps"])

    def test_empty_and_malformed_input(self):
        assert build_attack_chains([]) == []
        assert build_attack_chains(None) == []
        assert build_attack_chains([{}, {"vuln_id": None}]) == []

    def test_chain_never_exceeds_confirmed_evidence(self):
        # A finding with no recognizable role is excluded, not force-fitted.
        junk = _finding("weird_thing", ["something odd happened"])
        chains = build_attack_chains([AUTH_BYPASS, junk])
        assert chains == []  # only one real role present