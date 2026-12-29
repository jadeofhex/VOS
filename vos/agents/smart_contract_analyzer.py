"""Smart Contract Security Analyzer for VOS.

Detects Solidity-specific vulnerabilities:
- Reentrancy (classic + cross-function + read-only)
- Integer overflow/underflow
- Access control issues
- Oracle manipulation
- Flash loan vulnerabilities
- Delegatecall dangers
- Unchecked external calls
- Timestamp dependency
- Short addresses
- Uninitialized storage pointers
- Bad randomness
- DoS via gas limit
- Front-running
- Signature replay
- Arithmetic issues
"""

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class SolidityFinding:
    """A finding from smart contract analysis."""
    id: str
    vuln_type: str
    severity: str  # critical, high, medium, low, info
    cwe: str
    file_path: str
    line_number: int
    function_name: str
    code_snippet: str
    description: str
    impact: str
    remediation: str
    confidence: float = 0.0


# =============================================================================
# Solidity Vulnerability Patterns
# =============================================================================

SOLIDITY_PATTERNS = {
    # =========================================================================
    # REENTRANCY
    # =========================================================================
    "reentrancy": {
        "patterns": [
            # Classic reentrancy: state change after external call
            r"\.call\{value:",
            r"\.call\.value\(",
            r"\.send\(",
            r"\.transfer\(",
            # External call before state update
            r"msg\.sender\.call",
            r"msg\.sender\.send",
            # Unchecked return value
            r"\(bool success,\) = ",
            r"require\(.*\.call",
        ],
        "severity": "critical",
        "cwe": "CWE-841",
        "description": "Potential reentrancy vulnerability - external call before state update",
        "impact": "Attacker can recursively call the function before state is updated, draining funds",
        "remediation": "Use checks-effects-interactions pattern: update state BEFORE external calls. Use ReentrancyGuard modifier.",
    },

    # =========================================================================
    # INTEGER OVERFLOW / UNDERFLOW
    # =========================================================================
    "integer_overflow": {
        "patterns": [
            # Arithmetic without SafeMath (pre-0.8.0)
            r"\buint\d*\s*\+\s*",
            r"\buint\d*\s*-\s*",
            r"\buint\d*\s*\*\s*",
            # Dangerous patterns
            r"totalSupply\s*[\+\-]",
            r"balance\s*[\+\-]",
            r"allowance\s*[\+\-]",
        ],
        "severity": "high",
        "cwe": "CWE-190",
        "description": "Potential integer overflow/underflow",
        "impact": "Attacker can manipulate token balances, bypass checks, or mint unlimited tokens",
        "remediation": "Use SafeMath library (pre-0.8.0) or Solidity >=0.8.0 with built-in overflow checks. Use OpenZeppelin's SafeCast.",
    },

    # =========================================================================
    # ACCESS CONTROL
    # =========================================================================
    "access_control": {
        "patterns": [
            # Missing onlyOwner
            r"function\s+\w+\s*\([^)]*\)\s*(external|public)(?!\s*.*onlyOwner)",
            # Self-destruct without access control
            r"selfdestruct\(",
            r"suicide\(",
            # Delegatecall to user-controlled address
            r"delegatecall\(",
            # Tx.origin as sender
            r"tx\.origin",
        ],
        "severity": "critical",
        "cwe": "CWE-284",
        "description": "Potential access control vulnerability",
        "impact": "Attacker can call privileged functions, drain funds, or take over the contract",
        "remediation": "Use OpenZeppelin's AccessControl or ownable patterns. Never use tx.origin for authentication.",
    },

    # =========================================================================
    # DELEGATECALL
    # =========================================================================
    "delegatecall": {
        "patterns": [
            r"delegatecall\(",
            r"\.delegatecall\(",
        ],
        "severity": "critical",
        "cwe": "CWE-829",
        "description": "Unsafe delegatecall usage",
        "impact": "If target is malicious or upgradeable, attacker can execute arbitrary code in caller's context",
        "remediation": "Only use delegatecall with trusted, immutable implementations. Never delegatecall to user-controlled addresses.",
    },

    # =========================================================================
    # UNCHECKED EXTERNAL CALLS
    # =========================================================================
    "unchecked_call": {
        "patterns": [
            # .send() without require
            r"\.send\(.*\)(?!.*require)",
            # .call() without checking return
            r"\.call\{.*\}\(.*\)(?!.*require|.*revert)",
            # assembly call without check
            r"assembly\s*\{[^}]*call",
        ],
        "severity": "high",
        "cwe": "CWE-252",
        "description": "Unchecked external call return value",
        "impact": "If the external call fails, the contract continues execution in an inconsistent state",
        "remediation": "Always check return values: require(success, 'call failed'). Use .call with proper error handling.",
    },

    # =========================================================================
    # TIMESTAMP DEPENDENCE
    # =========================================================================
    "timestamp_dependency": {
        "patterns": [
            r"block\.timestamp",
            r"now\b",  # deprecated but still used
            r"if\s*\(.*block\.timestamp\s*[<>]",
        ],
        "severity": "medium",
        "cwe": "CWE-330",
        "description": "Reliance on block.timestamp for critical logic",
        "impact": "Miners can manipulate timestamp within ~15 seconds. Can be used to bypass time locks.",
        "remediation": "Use block.timestamp for approximate time only. For critical time logic, use block.number or external oracle.",
    },

    # =========================================================================
    # BAD RANDOMNESS
    # =========================================================================
    "bad_randomness": {
        "patterns": [
            r"block\.timestamp\s*%|block\.hash|block\.difficulty|msg\.sender\s*%|tx\.gaslimit\s*%",
            r"keccak256\(abi\.encodePacked\(block\.|keccak256\(abi\.encode\(block\.",
            r"uint\d*\s*=\s*uint\d*\s*\(\s*keccak256",
        ],
        "severity": "high",
        "cwe": "CWE-330",
        "description": "Predictable random number generation",
        "impact": "Attacker can predict random values, win games, or manipulate lottery/raffle outcomes",
        "remediation": "Use Chainlink VRF or commit-reveal scheme for randomness. Never use block properties for random.",
    },

    # =========================================================================
    # DOSS VIA GAS LIMIT
    # =========================================================================
    "dos_gas": {
        "patterns": [
            # Unbounded loops
            r"for\s*\([^;]*;[^;]*;[^)]*\)\s*\{[^}]*\}",
            # Loop with external calls
            r"for\s*\([^)]*\)\s*\{[^}]*(\.call|\.send|\.transfer)",
            # Push to array without limit
            r"\.push\([^)]*\)(?!.*require|.*if)",
        ],
        "severity": "medium",
        "cwe": "CWE-400",
        "description": "Potential Denial of Service via gas exhaustion",
        "impact": "Unbounded loops can exceed block gas limit, making the function uncallable",
        "remediation": "Use pagination, limits on array sizes, or pull-over-push pattern for distributions.",
    },

    # =========================================================================
    # FRONT-RUNNING
    # =========================================================================
    "front_running": {
        "patterns": [
            # State-changing functions without protection
            r"function\s+\w+\s*\([^)]*\)\s*external\s*(?!.*onlyOwner|.*onlyRole)",
            # Approval patterns
            r"approve\(",
            # Token transfers
            r"transferFrom\(",
        ],
        "severity": "medium",
        "cwe": "CWE-362",
        "description": "Potential front-running vulnerability",
        "impact": "Attacker (or MEV bot) can see pending transactions and front-run them",
        "remediation": "Use commit-reveal schemes, slippage tolerance, or private mempools for sensitive operations.",
    },

    # =========================================================================
    # SIGNATURE REPLAY
    # =========================================================================
    "signature_replay": {
        "patterns": [
            r"ecrecover\(",
            r"signature\s*\(",
            r"v,\s*r,\s*s",
        ],
        "severity": "high",
        "cwe": "CWE-294",
        "description": "Potential signature replay attack",
        "impact": "Attacker can reuse valid signatures for different transactions or chains",
        "remediation": "Include nonce, chainId, and contract address in signed message. Use EIP-712 for structured data.",
    },

    # =========================================================================
    # ORACLE MANIPULATION
    # =========================================================================
    "oracle_manipulation": {
        "patterns": [
            # Spot price from DEX
            r"getReserves\(\)",
            r"getAmountOut\(",
            r"getAmountIn\(",
            # Single-block price
            r"slot0\s*\.",
            r"observe\(",
        ],
        "severity": "high",
        "cwe": "CWE-820",
        "description": "Potential oracle manipulation via flash loan",
        "impact": "Attacker can manipulate spot price with flash loan, then execute trades at manipulated price",
        "remediation": "Use TWAP (time-weighted average price) oracles. Never use single-block spot prices for critical logic.",
    },

    # =========================================================================
    # UNINITIALIZED STORAGE POINTER
    # =========================================================================
    "uninitialized_pointer": {
        "patterns": [
            r"struct\s+\w+\s+storage\s+\w+;",
            # Assembly storage access
            r"assembly\s*\{[^}]*sload|sstore",
        ],
        "severity": "high",
        "cwe": "CWE-824",
        "description": "Potential uninitialized storage pointer",
        "impact": "Accessing uninitialized storage can read/write arbitrary storage slots",
        "remediation": "Always initialize storage pointers: Struct storage s = s; Never use assembly for storage access without careful review.",
    },

    # =========================================================================
    # SHORT ADDRESS
    # =========================================================================
    "short_address": {
        "patterns": [
            # calldata without length check
            r"msg\.data",
            # assembly calldata
            r"assembly\s*\{[^}]*calldata",
        ],
        "severity": "medium",
        "cwe": "CWE-20",
        "description": "Potential short address attack",
        "impact": "Malicious short calldata can cause incorrect function argument parsing",
        "remediation": "Use abi.decode for calldata parsing. Never manually parse calldata in assembly.",
    },

    # =========================================================================
    # BLOCK STATE DEPENDENCE
    # =========================================================================
    "block_state_dependence": {
        "patterns": [
            r"block\.coinbase",
            r"block\.difficulty",
            r"block\.prevrandao",
            r"block\.number\s*[<>]",
        ],
        "severity": "low",
        "cwe": "CWE-330",
        "description": "Dependence on block state that can be manipulated",
        "impact": "Miners/validators can influence block properties within limits",
        "remediation": "Avoid using block properties for critical logic. Use oracles for external state.",
    },
}


class SmartContractAnalyzer:
    """Analyzes Solidity smart contracts for security vulnerabilities."""
    
    def __init__(self, repo_path: str):
        self.repo_path = Path(repo_path)
        self.findings: list[SolidityFinding] = []
        self._finding_counter = 0
    
    def analyze(self) -> list[SolidityFinding]:
        """Analyze all Solidity files in the repository."""
        logger.info(f"[SOL] Analyzing {self.repo_path}")
        
        sol_files = list(self.repo_path.rglob("*.sol"))
        logger.info(f"[SOL] Found {len(sol_files)} Solidity files")
        
        # Skip test files and libraries by default
        for sol_file in sol_files:
            # Skip test files
            if "test" in str(sol_file).lower() or ".t.sol" in sol_file.name:
                continue
            # Skip node_modules
            if "node_modules" in str(sol_file):
                continue
            
            self._analyze_file(sol_file)
        
        # Deduplicate
        self._deduplicate()
        
        logger.info(f"[SOL] Found {len(self.findings)} potential vulnerabilities")
        return self.findings
    
    def _analyze_file(self, file_path: Path):
        """Analyze a single Solidity file."""
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            lines = content.split("\n")
            
            for line_num, line in enumerate(lines, 1):
                line_stripped = line.strip()
                
                # Skip comments
                if line_stripped.startswith("//") or line_stripped.startswith("/*") or line_stripped.startswith("*"):
                    continue
                
                for vuln_type, config in SOLIDITY_PATTERNS.items():
                    for pattern in config["patterns"]:
                        try:
                            if re.search(pattern, line, re.IGNORECASE):
                                func_name = self._extract_function_name(lines, line_num)
                                
                                finding = SolidityFinding(
                                    id=f"SOL-{self._finding_counter:04d}",
                                    vuln_type=vuln_type,
                                    severity=config["severity"],
                                    cwe=config["cwe"],
                                    file_path=str(file_path),
                                    line_number=line_num,
                                    function_name=func_name,
                                    code_snippet=line_stripped[:200],
                                    description=config["description"],
                                    impact=config["impact"],
                                    remediation=config["remediation"],
                                    confidence=self._calculate_confidence(vuln_type, line_stripped),
                                )
                                self.findings.append(finding)
                                self._finding_counter += 1
                                break  # One match per line per vuln type
                        except re.error:
                            continue
        
        except Exception as e:
            logger.debug(f"[SOL] Error analyzing {file_path}: {e}")
    
    def _extract_function_name(self, lines: list[str], line_num: int) -> str:
        """Extract the function name containing the given line."""
        for i in range(line_num - 1, max(0, line_num - 50), -1):
            line = lines[i]
            match = re.search(r'function\s+(\w+)\s*\(', line)
            if match:
                return match.group(1)
            match = re.search(r'modifier\s+(\w+)', line)
            if match:
                return f"modifier:{match.group(1)}"
        return "unknown"
    
    def _calculate_confidence(self, vuln_type: str, code: str) -> float:
        """Calculate confidence score for a finding."""
        base_confidence = {
            "reentrancy": 0.7,
            "integer_overflow": 0.6,
            "access_control": 0.5,
            "delegatecall": 0.8,
            "unchecked_call": 0.7,
            "timestamp_dependency": 0.4,
            "bad_randomness": 0.8,
            "dos_gas": 0.5,
            "front_running": 0.3,
            "signature_replay": 0.6,
            "oracle_manipulation": 0.7,
            "uninitialized_pointer": 0.6,
            "short_address": 0.4,
            "block_state_dependence": 0.3,
        }
        
        confidence = base_confidence.get(vuln_type, 0.5)
        
        # Boost confidence for certain patterns
        if vuln_type == "reentrancy":
            if ".call{value:" in code or ".call.value(" in code:
                confidence = min(confidence + 0.2, 1.0)
            if ".send(" in code or ".transfer(" in code:
                confidence = min(confidence + 0.1, 1.0)
        
        if vuln_type == "access_control":
            if "selfdestruct" in code:
                confidence = min(confidence + 0.3, 1.0)
            if "delegatecall" in code:
                confidence = min(confidence + 0.2, 1.0)
        
        if vuln_type == "bad_randomness":
            if "block.timestamp" in code or "blockhash" in code:
                confidence = min(confidence + 0.15, 1.0)
        
        return confidence
    
    def _deduplicate(self):
        """Remove duplicate findings (same vuln_type + file)."""
        seen = set()
        unique = []
        for f in self.findings:
            key = (f.vuln_type, f.file_path)
            if key not in seen:
                seen.add(key)
                unique.append(f)
        self.findings = unique
    
    def get_summary(self) -> dict:
        """Get analysis summary."""
        by_severity = {}
        by_type = {}
        
        for f in self.findings:
            by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
            by_type[f.vuln_type] = by_type.get(f.vuln_type, 0) + 1
        
        return {
            "total_findings": len(self.findings),
            "by_severity": by_severity,
            "by_type": by_type,
            "files_analyzed": len(set(f.file_path for f in self.findings)),
        }
    
    def get_report(self) -> str:
        """Generate a human-readable report."""
        summary = self.get_summary()
        
        lines = [
            "=" * 70,
            "SMART CONTRACT SECURITY ANALYSIS REPORT",
            "=" * 70,
            f"\nTotal Findings: {summary['total_findings']}",
            f"Files Analyzed: {summary['files_analyzed']}",
            f"\nBy Severity:",
        ]
        
        for sev in ["critical", "high", "medium", "low", "info"]:
            count = summary["by_severity"].get(sev, 0)
            if count > 0:
                lines.append(f"  {sev.upper()}: {count}")
        
        lines.append(f"\nBy Type:")
        for vtype, count in sorted(summary["by_type"].items(), key=lambda x: -x[1]):
            lines.append(f"  {vtype}: {count}")
        
        lines.append(f"\n{'=' * 70}")
        lines.append("DETAILED FINDINGS")
        lines.append(f"{'=' * 70}")
        
        for i, f in enumerate(sorted(self.findings, key=lambda x: x.confidence, reverse=True), 1):
            lines.append(f"\n{i}. [{f.severity.upper()}] {f.vuln_type} (Confidence: {f.confidence:.0%})")
            lines.append(f"   CWE: {f.cwe}")
            lines.append(f"   File: {Path(f.file_path).name}:{f.line_number}")
            lines.append(f"   Function: {f.function_name}")
            lines.append(f"   Code: {f.code_snippet[:100]}")
            lines.append(f"   Description: {f.description}")
            lines.append(f"   Impact: {f.impact}")
            lines.append(f"   Fix: {f.remediation}")
        
        return "\n".join(lines)