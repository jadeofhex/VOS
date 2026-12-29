"""Unit tests for the Solana / Anchor analysis and PoC helpers."""

from pathlib import Path

import pytest

from vos.agents.solana_tester import (
    _is_wen_marketplace_repo,
    _program_ids,
    _target_ready,
    analyze_rust_static,
    build_solana_exploit_spec,
    finding_to_integrated_finding,
    is_solana_target,
    lead_kwargs_from_finding,
    poc_spec_from_finding,
)


TAUTOLOGY_SOURCE = """
#[derive(Accounts)]
pub struct FulfillListing<'info> {
    #[account(
        constraint = args.buy_amount.eq(&args.buy_amount) @ Err::ListingAmountMismatch
    )]
    pub listing: Account<'info, Listing>,

    /// CHECK: validated by the marketplace handler
    pub manager: UncheckedAccount<'info>,
}

pub fn handler(ctx: Context<FulfillListing>, args: FulfillListingArgs) -> Result<()> {
    let royalty = args.buy_amount * 1000 / 10000;
    Ok(())
}
"""


def _make_wen_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "wen-program-library"
    buy = repo / "programs" / "wen_wns_marketplace" / "src" / "instructions" / "listing" / "buy.rs"
    buy.parent.mkdir(parents=True)
    buy.write_text(TAUTOLOGY_SOURCE, encoding="utf-8")
    return repo


def test_is_solana_target_detects_anchor_toml(tmp_path: Path):
    (tmp_path / "Anchor.toml").write_text("[programs.localnet]\n", encoding="utf-8")
    assert is_solana_target(tmp_path)


def test_is_solana_target_detects_anchor_lang_dependency(tmp_path: Path):
    (tmp_path / "Cargo.toml").write_text('[dependencies]\nanchor-lang = "0.30.1"\n', encoding="utf-8")
    assert is_solana_target(tmp_path)


def test_is_solana_target_rejects_plain_repo(tmp_path: Path):
    (tmp_path / "README.md").write_text("not solana", encoding="utf-8")
    assert not is_solana_target(tmp_path)


def test_analyze_rust_static_detects_tautology_and_respects_check(tmp_path: Path):
    repo = _make_wen_repo(tmp_path)
    findings = analyze_rust_static(repo)

    assert any(f["vuln_id"] == "tautological_constraint" for f in findings)
    tautology = next(f for f in findings if f["vuln_id"] == "tautological_constraint")
    assert tautology["line_number"] == 5
    assert "buy_amount.eq(&args.buy_amount)" in tautology["vulnerable_code"]
    assert not any(f["vuln_id"] == "unchecked_account" for f in findings)


def test_wen_marketplace_repo_guard(tmp_path: Path):
    repo = _make_wen_repo(tmp_path)
    assert _is_wen_marketplace_repo(repo)

    (repo / "programs" / "wen_wns_marketplace" / "src" / "instructions" / "listing" / "buy.rs").write_text(
        "pub fn handler() {}", encoding="utf-8"
    )
    assert not _is_wen_marketplace_repo(repo)


def test_build_solana_exploit_spec_generates_anchor_test(tmp_path: Path):
    repo = _make_wen_repo(tmp_path)
    finding = {
        "id": "FIND-abc123",
        "vuln_id": "tautological_constraint",
    }
    spec = build_solana_exploit_spec(finding, repo)

    assert spec is not None
    assert spec["method"] == "ANCHOR-TEST"
    assert spec["endpoint"] == "tests/vos_exploit_find_abc123.test.ts"
    assert spec["runner"] == "solana_test_validator"
    assert "buyAmount" in spec["test_source"]
    assert "VOS_EXPLOIT_EVIDENCE" in spec["test_source"]


def test_build_solana_exploit_spec_rejects_unsupported_finding(tmp_path: Path):
    repo = _make_wen_repo(tmp_path)
    assert build_solana_exploit_spec({"vuln_id": "unwrap_panic"}, repo) is None


def test_program_ids_falls_back_to_anchor_toml(tmp_path: Path):
    (tmp_path / "Anchor.toml").write_text(
        '[programs.localnet]\nwen_wns_marketplace = "sALEeD9VGNquoGSXvUAKLeVbXdjiPCb3FTuTm1xSLod"\n',
        encoding="utf-8",
    )
    assert _program_ids(tmp_path) == {
        "wen_wns_marketplace": "sALEeD9VGNquoGSXvUAKLeVbXdjiPCb3FTuTm1xSLod"
    }


def test_target_ready_requires_so_and_idl(tmp_path: Path):
    repo = _make_wen_repo(tmp_path)
    assert not _target_ready(repo)

    (repo / "target" / "deploy").mkdir(parents=True)
    (repo / "target" / "deploy" / "wen_wns_marketplace.so").write_bytes(b"\x00")
    assert not _target_ready(repo)

    (repo / "target" / "idl").mkdir(parents=True)
    (repo / "target" / "idl" / "wen_wns_marketplace.json").write_text("{}", encoding="utf-8")
    assert _target_ready(repo)


def test_finding_conversion_helpers():
    finding = {
        "id": "FIND-1",
        "vuln_id": "tautological_constraint",
        "vuln_name": "Tautological Constraint",
        "category": "logic_validation",
        "severity": "high",
        "cwe": "CWE-20",
        "file_path": "buy.rs",
        "line_number": 45,
        "function_name": "handler",
        "vulnerable_code": "constraint = true",
        "full_function": "fn handler() {}",
        "why_vulnerable": "always true",
        "security_impact": "royalty bypass",
        "confidence": 0.9,
        "tags": ["solana", "rust"],
        "source": "rust_pattern",
        "kb_query": "business logic validation",
    }

    integrated = finding_to_integrated_finding(finding)
    assert integrated.vuln_id == "tautological_constraint"
    assert integrated.line_number == 45
    assert integrated.source == "rust_pattern"
    assert integrated.kb_query == "business logic validation"

    lead = lead_kwargs_from_finding(finding)
    assert lead["severity"] == "high"
    assert lead["cwe"] == "CWE-20"
    assert "local solana-test-validator" in lead["test_strategy"]


def test_poc_spec_from_finding_requires_generated_source():
    assert poc_spec_from_finding({"exploit_test_source": ""}, "/repo") is None

    spec = poc_spec_from_finding(
        {
            "exploit_test_source": "test source",
            "exploit_test_filename": "poc.test.ts",
            "exploit_method": "ANCHOR-TEST",
            "exploit_endpoint": "tests/poc.test.ts",
            "exploit_runner": "solana_test_validator",
        },
        "/repo",
    )
    assert spec is not None
    assert spec["test_filename"] == "poc.test.ts"
    assert spec["runner"] == "solana_test_validator"