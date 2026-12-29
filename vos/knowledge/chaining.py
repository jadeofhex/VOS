"""Vulnerability chaining engine.

Identifies and constructs attack chains by combining multiple vulnerabilities
to achieve higher-impact attacks than any single vulnerability alone.
"""

import logging
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class ChainNode:
    """A node in a vulnerability chain."""
    vuln_id: str
    vuln_name: str
    role: str  # "entry_point", "enabler", "amplifier", "target"
    description: str = ""
    position: int = 0


@dataclass
class AttackChain:
    """A complete attack chain composed of multiple vulnerabilities."""
    chain_id: str
    name: str
    description: str
    nodes: list[ChainNode] = field(default_factory=list)
    combined_severity: str = "critical"
    combined_impact: str = ""
    difficulty: str = "hard"
    prerequisites: list[str] = field(default_factory=list)
    steps: list[str] = field(default_factory=list)

    def to_context_string(self) -> str:
        """Generate context string for LLM prompts."""
        parts = [f"## Attack Chain: {self.name}"]
        parts.append(f"Combined Severity: {self.combined_severity}")
        parts.append(f"{self.description}")

        parts.append("\n### Chain Steps:")
        for i, node in enumerate(self.nodes, 1):
            parts.append(f"{i}. [{node.role.upper()}] {node.vuln_name}: {node.description}")

        if self.steps:
            parts.append("\n### Execution Steps:")
            for i, step in enumerate(self.steps, 1):
                parts.append(f"{i}. {step}")

        if self.prerequisites:
            parts.append(f"\n### Prerequisites: {', '.join(self.prerequisites)}")

        if self.combined_impact:
            parts.append(f"\n### Impact: {self.combined_impact}")

        return "\n".join(parts)


class VulnerabilityChainer:
    """Identifies and constructs vulnerability attack chains.

    Analyzes vulnerability relationships to find chains where
    multiple vulnerabilities combine for higher impact.
    """

    def __init__(self, vulnerability_kb):
        self.kb = vulnerability_kb
        self._chains: dict[str, AttackChain] = {}
        self._build_known_chains()

    def _build_known_chains(self):
        """Build known attack chains from vulnerability relationships."""
        # Pre-defined high-value chains
        self._add_chain(AttackChain(
            chain_id="chain_sqli_to_rce",
            name="SQL Injection to Remote Code Execution",
            description="Chain SQL injection with database features to achieve server-level code execution",
            nodes=[
                ChainNode("sql_injection", "SQL Injection", "entry_point", "Initial access via SQLi"),
                ChainNode("file_read", "Arbitrary File Read", "enabler", "Read config files for credentials"),
                ChainNode("auth_bypass", "Authentication Bypass", "enabler", "Use stolen credentials or bypass auth"),
                ChainNode("rce", "Remote Code Execution", "target", "Execute commands on server"),
            ],
            combined_severity="critical",
            combined_impact="Complete server compromise from a single SQL injection point",
            difficulty="hard",
            prerequisites=["SQL injection point found", "Database has file read/write capabilities"],
            steps=[
                "Identify SQL injection point in web application",
                "Use SQLi to extract database credentials or read config files",
                "Use credentials to access application admin panel",
                "Find code execution endpoint or use database features (xp_cmdshell, INTO OUTFILE)",
                "Execute arbitrary commands on server",
            ],
        ))

        self._add_chain(AttackChain(
            chain_id="chain_ssrf_to_cloud",
            name="SSRF to Cloud Infrastructure Compromise",
            description="Chain SSRF with cloud metadata access to compromise cloud infrastructure",
            nodes=[
                ChainNode("ssrf", "Server-Side Request Forgery", "entry_point", "Initial access via SSRF"),
                ChainNode("cloud_metadata", "Cloud Metadata Exposure", "enabler", "Steal cloud credentials"),
                ChainNode("cloud_admin", "Cloud Admin Access", "target", "Full cloud infrastructure control"),
            ],
            combined_severity="critical",
            combined_impact="Complete cloud infrastructure compromise from a single SSRF",
            difficulty="medium",
            prerequisites=["SSRF found", "Application running in cloud environment"],
            steps=[
                "Identify SSRF vulnerability in web application",
                "Access cloud metadata endpoint (169.254.169.254)",
                "Extract IAM credentials from metadata service",
                "Use stolen credentials to access cloud APIs",
                "Escalate to admin access if IAM role permits",
            ],
        ))

        self._add_chain(AttackChain(
            chain_id="chain_xss_to_account_takeover",
            name="XSS to Account Takeover",
            description="Chain XSS with session theft to take over user accounts",
            nodes=[
                ChainNode("xss", "Cross-Site Scripting", "entry_point", "Inject malicious script"),
                ChainNode("session_hijack", "Session Hijacking", "enabler", "Steal session tokens"),
                ChainNode("account_takeover", "Account Takeover", "target", "Full account control"),
            ],
            combined_severity="high",
            combined_impact="Take over any user's account including admins",
            difficulty="medium",
            prerequisites=["XSS vulnerability found", "Victim interaction required"],
            steps=[
                "Identify XSS vulnerability in web application",
                "Craft payload that steals cookies/session tokens",
                "Deliver payload to victim (phishing, stored XSS)",
                "Use stolen session to impersonate victim",
                "If admin, gain full application control",
            ],
        ))

        self._add_chain(AttackChain(
            chain_id="chain_deser_to_rce",
            name="Deserialization to RCE",
            description="Chain unsafe deserialization with gadget chains for code execution",
            nodes=[
                ChainNode("unsafe_deserialization", "Unsafe Deserialization", "entry_point", "Submit malicious serialized object"),
                ChainNode("gadget_chains", "Gadget Chains", "enabler", "Use library gadgets for code exec"),
                ChainNode("rce", "Remote Code Execution", "target", "Execute arbitrary code"),
            ],
            combined_severity="critical",
            combined_impact="Remote code execution via deserialization",
            difficulty="medium",
            prerequisites=["Deserialization endpoint found", "Gadget library on classpath"],
            steps=[
                "Identify deserialization endpoint (pickle, Java ObjectInputStream, etc.)",
                "Determine serialization format and available libraries",
                "Find or construct gadget chain (ysoserial, phpggc)",
                "Craft malicious payload using gadget chain",
                "Submit payload to trigger code execution",
            ],
        ))

        self._add_chain(AttackChain(
            chain_id="chain_ssti_to_rce",
            name="Template Injection to RCE",
            description="Chain SSTI with template engine features for code execution",
            nodes=[
                ChainNode("ssti", "Server-Side Template Injection", "entry_point", "Inject template expressions"),
                ChainNode("dynamic_eval", "Dynamic Code Evaluation", "enabler", "Evaluate arbitrary code via template"),
                ChainNode("rce", "Remote Code Execution", "target", "Execute system commands"),
            ],
            combined_severity="critical",
            combined_impact="Remote code execution via template injection",
            difficulty="medium",
            prerequisites=["SSTI vulnerability found", "Template engine supports code execution"],
            steps=[
                "Identify SSTI in template rendering ({{7*7}} test)",
                "Determine template engine (Jinja2, Twig, Freemarker, etc.)",
                "Research engine-specific RCE payloads",
                "Inject payload to execute system commands",
                "Establish persistent access if needed",
            ],
        ))

        self._add_chain(AttackChain(
            chain_id="chain_path_traversal_to_rce",
            name="Path Traversal to RCE",
            description="Chain path traversal with file write for persistent code execution",
            nodes=[
                ChainNode("path_traversal", "Path Traversal", "entry_point", "Read/write files outside intended directory"),
                ChainNode("arbitrary_write", "Arbitrary File Write", "enabler", "Write webshell or modify config"),
                ChainNode("rce", "Remote Code Execution", "target", "Execute code via webshell"),
            ],
            combined_severity="critical",
            combined_impact="Persistent server compromise via file write",
            difficulty="medium",
            prerequisites=["Path traversal found", "Writable web directory exists"],
            steps=[
                "Identify path traversal in file operations",
                "Determine web root and writable directories",
                "Write webshell (PHP, Python, etc.) to web-accessible path",
                "Access webshell to execute commands",
                "Establish persistence (cron, startup scripts)",
            ],
        ))

        self._add_chain(AttackChain(
            chain_id="chain_container_to_host",
            name="Container Escape to Host Compromise",
            description="Chain container vulnerability with host access for infrastructure compromise",
            nodes=[
                ChainNode("container_escape", "Container Escape", "entry_point", "Escape container isolation"),
                ChainNode("host_access", "Host Access", "enabler", "Gain access to host system"),
                ChainNode("lateral_movement", "Lateral Movement", "target", "Pivot to other infrastructure"),
            ],
            combined_severity="critical",
            combined_impact="Complete infrastructure compromise from container",
            difficulty="hard",
            prerequisites=["Container access", "Misconfigured container or kernel vulnerability"],
            steps=[
                "Identify container escape vector (privileged, docker.sock, kernel vuln)",
                "Escape container isolation",
                "Access host filesystem and processes",
                "Extract host credentials and network info",
                "Pivot to other hosts and services",
            ],
        ))

        self._add_chain(AttackChain(
            chain_id="chain_auth_bypass_to_admin",
            name="Authentication Bypass to Admin Access",
            description="Chain auth bypass techniques to gain administrative access",
            nodes=[
                ChainNode("auth_bypass", "Authentication Bypass", "entry_point", "Bypass authentication"),
                ChainNode("jwt_flaws", "JWT Vulnerabilities", "enabler", "Forge admin tokens"),
                ChainNode("priv_esc", "Privilege Escalation", "target", "Gain admin privileges"),
            ],
            combined_severity="critical",
            combined_impact="Full administrative access to application",
            difficulty="medium",
            prerequisites=["Auth mechanism identified", "JWT or token-based auth"],
            steps=[
                "Identify authentication mechanism (JWT, session, OAuth)",
                "Find auth bypass vector (algorithm confusion, none alg, etc.)",
                "Forge token with admin role/claims",
                "Access admin endpoints with forged token",
                "Escalate to full infrastructure control",
            ],
        ))

        self._add_chain(AttackChain(
            chain_id="chain_supply_chain",
            name="Supply Chain Compromise",
            description="Chain dependency and build vulnerabilities for widespread compromise",
            nodes=[
                ChainNode("dependency_confusion", "Dependency Confusion", "entry_point", "Inject malicious dependency"),
                ChainNode("insecure_build", "Insecure Build Scripts", "enabler", "Execute code during build"),
                ChainNode("rce", "Remote Code Execution", "target", "Compromise build pipeline and deployments"),
            ],
            combined_severity="critical",
            combined_impact="Widespread supply chain compromise",
            difficulty="hard",
            prerequisites=["Package name knowledge", "Public registry access"],
            steps=[
                "Identify internal package names from source or docs",
                "Publish malicious package with higher version to public registry",
                "Wait for automated dependency resolution to pick up malicious package",
                "Malicious package executes during install/build",
                "Compromise CI/CD pipeline and deployed applications",
            ],
        ))

        self._add_chain(AttackChain(
            chain_id="chain_race_to_financial",
            name="Race Condition to Financial Fraud",
            description="Chain race conditions with business logic flaws for financial gain",
            nodes=[
                ChainNode("race_condition", "Race Condition", "entry_point", "Exploit timing window"),
                ChainNode("business_logic", "Business Logic Flaw", "enabler", "Bypass financial controls"),
                ChainNode("financial_fraud", "Financial Fraud", "target", "Unauthorized financial operations"),
            ],
            combined_severity="high",
            combined_impact="Financial fraud through race conditions",
            difficulty="medium",
            prerequisites=["Financial operation identified", "No proper locking"],
            steps=[
                "Identify financial operation (transfer, purchase, withdrawal)",
                "Find race condition window (check-then-act)",
                "Send parallel requests to exploit race",
                "Exceed balance or quota limits",
                "Complete unauthorized financial operations",
            ],
        ))

    def _add_chain(self, chain: AttackChain):
        """Add an attack chain."""
        self._chains[chain.chain_id] = chain

    def get_chain(self, chain_id: str) -> Optional[AttackChain]:
        """Get a chain by ID."""
        return self._chains.get(chain_id)

    def list_chains(self) -> list[AttackChain]:
        """List all known attack chains."""
        return list(self._chains.values())

    def find_chains_for_vuln(self, vuln_id: str) -> list[AttackChain]:
        """Find all chains that include a specific vulnerability."""
        results = []
        for chain in self._chains.values():
            for node in chain.nodes:
                if node.vuln_id == vuln_id:
                    results.append(chain)
                    break
        return results

    def suggest_chains(self, available_vulns: list[str]) -> list[AttackChain]:
        """Suggest attack chains given a list of available vulnerabilities.

        Args:
            available_vulns: List of vulnerability IDs found in target

        Returns:
            List of applicable attack chains, sorted by feasibility
        """
        applicable = []
        for chain in self._chains.values():
            chain_vuln_ids = [node.vuln_id for node in chain.nodes]
            # Check if all required vulns are available
            if all(vid in available_vulns for vid in chain_vuln_ids):
                applicable.append(chain)

        # Sort by difficulty (easier first)
        difficulty_order = {"easy": 0, "medium": 1, "hard": 2}
        applicable.sort(key=lambda c: difficulty_order.get(c.difficulty, 3))

        return applicable

    def get_chain_context(self, chain_id: str) -> str:
        """Get context string for a specific chain."""
        chain = self._chains.get(chain_id)
        if not chain:
            return ""
        return chain.to_context_string()

    def get_all_chain_contexts(self) -> str:
        """Get context for all chains (for LLM prompts)."""
        parts = ["## Known Attack Chains\n"]
        for chain in self._chains.values():
            parts.append(f"\n### {chain.name}")
            parts.append(f"Severity: {chain.combined_severity}")
            parts.append(f"Difficulty: {chain.difficulty}")
            parts.append(chain.description)
            parts.append("\nChain path:")
            for i, node in enumerate(chain.nodes, 1):
                parts.append(f"  {i}. [{node.role}] {node.vuln_name}")
        return "\n".join(parts)

    def get_chaining_stats(self) -> dict:
        """Get statistics about known chains."""
        return {
            "total_chains": len(self._chains),
            "by_severity": {},
            "by_difficulty": {},
        }