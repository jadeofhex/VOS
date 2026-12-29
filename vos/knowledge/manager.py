"""Vulnerability knowledge manager.

Provides a high-level API for VOS agents to query, search, and use
the vulnerability knowledge base during security investigations.
"""

import logging
from typing import Optional

from vos.knowledge.vulnerabilities import VulnerabilityKB, Vulnerability, VulnCategory
from vos.knowledge.chaining import VulnerabilityChainer, AttackChain

logger = logging.getLogger(__name__)


class VulnerabilityKnowledgeManager:
    """High-level API for vulnerability knowledge.

    This manager provides agents with:
    - Vulnerability lookup and search
    - Detection pattern queries
    - Exploit technique guidance
    - Vulnerability crafting guidance
    - Attack chain suggestions
    - Context generation for LLM prompts
    """

    def __init__(self):
        self.kb = VulnerabilityKB()
        self.chainer = VulnerabilityChainer(self.kb)
        logger.info(
            f"Vulnerability knowledge base initialized: "
            f"{self.kb.get_stats()['total_vulnerabilities']} vulnerabilities, "
            f"{self.chainer.get_chaining_stats()['total_chains']} chains"
        )

    # =========================================================================
    # Vulnerability Lookup
    # =========================================================================

    def get_vulnerability(self, vuln_id: str) -> Optional[Vulnerability]:
        """Get a vulnerability by ID."""
        return self.kb.get(vuln_id)

    def search_vulnerabilities(self, query: str) -> list[Vulnerability]:
        """Search vulnerabilities by name, description, or tags."""
        return self.kb.search(query)

    def list_by_category(self, category: VulnCategory) -> list[Vulnerability]:
        """List vulnerabilities in a category."""
        return self.kb.list_by_category(category)

    def list_all_vulnerabilities(self) -> list[Vulnerability]:
        """List all known vulnerabilities."""
        return self.kb.list_all()

    def get_categories(self) -> list[VulnCategory]:
        """Get all vulnerability categories."""
        return self.kb.get_categories()

    def get_stats(self) -> dict:
        """Get knowledge base statistics."""
        return self.kb.get_stats()

    # =========================================================================
    # Detection Guidance
    # =========================================================================

    def get_detection_context(self, vuln_id: str) -> str:
        """Get detection-focused context for LLM prompts.

        Use this when asking an LLM to find a specific vulnerability
        in source code.
        """
        return self.kb.get_detection_context(vuln_id)

    def get_detection_context_for_category(self, category: VulnCategory) -> str:
        """Get detection context for all vulnerabilities in a category."""
        vulns = self.kb.list_by_category(category)
        parts = [f"## Detection Guide: {category.value.upper()}\n"]
        for vuln in vulns:
            parts.append(f"\n### {vuln.name}")
            parts.append(vuln.description)
            for dp in vuln.detection_patterns[:2]:
                parts.append(f"- Pattern: {dp.name}")
                if dp.vulnerable_example:
                    parts.append(f"  Example: {dp.vulnerable_example[:300]}")
        return "\n".join(parts)

    def match_vulnerabilities_to_code(self, code_snippet: str) -> list[Vulnerability]:
        """Match a code snippet against known vulnerability patterns.

        Returns vulnerabilities whose detection patterns match the code.
        """
        import re
        matches = []

        for vuln in self.kb.list_all():
            for dp in vuln.detection_patterns:
                if dp.pattern:
                    try:
                        if re.search(dp.pattern, code_snippet, re.IGNORECASE | re.MULTILINE):
                            matches.append(vuln)
                            break
                    except re.error:
                        continue

        return matches

    # =========================================================================
    # Exploit Guidance
    # =========================================================================

    def get_exploit_context(self, vuln_id: str) -> str:
        """Get exploit-focused context for LLM prompts.

        Use this when asking an LLM to develop an exploit for a
        specific vulnerability.
        """
        return self.kb.get_exploit_context(vuln_id)

    def get_exploit_strategies(self, vuln_id: str) -> list[dict]:
        """Get exploit strategies for a vulnerability."""
        vuln = self.kb.get(vuln_id)
        if not vuln:
            return []

        strategies = []
        for et in vuln.exploit_techniques:
            strategies.append({
                "name": et.name,
                "description": et.description,
                "payloads": et.payloads,
                "tools": et.tools,
                "prerequisites": et.prerequisites,
                "impact": et.impact,
                "difficulty": et.difficulty,
            })
        return strategies

    def suggest_exploit_approach(self, vuln_id: str, context: str = "") -> str:
        """Suggest an exploit approach based on vulnerability and context.

        Generates a prompt for LLM to develop specific exploit.
        """
        vuln = self.kb.get(vuln_id)
        if not vuln:
            return f"Unknown vulnerability: {vuln_id}"

        exploit_ctx = self.kb.get_exploit_context(vuln_id)

        prompt = f"""You are an expert security researcher developing a proof-of-concept exploit.

## Target Vulnerability: {vuln.name}
{exploit_ctx}

## Additional Context:
{context}

## Task:
Develop a specific, working proof-of-concept exploit for this vulnerability.
Include:
1. The exact payload(s) to use
2. Step-by-step exploitation process
3. Expected output on success
4. How to verify the exploit worked

Focus on safe, controlled testing in an isolated environment.
"""
        return prompt

    # =========================================================================
    # Vulnerability Crafting Guidance
    # =========================================================================

    def get_crafting_context(self, vuln_id: str) -> str:
        """Get vulnerability crafting context for LLM prompts.

        Use this when asking an LLM to craft a new vulnerability
        that can lead to a specific type.
        """
        return self.kb.get_crafting_context(vuln_id)

    def get_crafting_strategies(self, vuln_id: str) -> list[dict]:
        """Get crafting strategies for introducing a vulnerability."""
        vuln = self.kb.get(vuln_id)
        if not vuln:
            return []

        strategies = []
        for ct in vuln.crafting_techniques:
            strategies.append({
                "name": ct.name,
                "description": ct.description,
                "introduction_patterns": ct.introduction_patterns,
                "conditions": ct.conditions,
                "bypass_techniques": ct.bypass_techniques,
            })
        return strategies

    def suggest_vulnerability_crafting(self, target_vuln_id: str, code_context: str = "") -> str:
        """Suggest how to craft a vulnerability that leads to a target type.

        Generates a prompt for LLM to create vulnerable code patterns.
        """
        vuln = self.kb.get(target_vuln_id)
        if not vuln:
            return f"Unknown vulnerability: {target_vuln_id}"

        crafting_ctx = self.kb.get_crafting_context(target_vuln_id)

        prompt = f"""You are a security researcher studying vulnerability patterns.

## Target Vulnerability Type: {vuln.name}
{crafting_ctx}

## Code Context:
{code_context}

## Task:
Analyze the code and identify:
1. How a {vuln.name} vulnerability could be introduced
2. Specific code patterns that would create this vulnerability
3. What conditions would need to exist for exploitation
4. How existing protections could be bypassed

Provide specific, actionable findings with code examples.
This is for educational security research purposes.
"""
        return prompt

    # =========================================================================
    # Attack Chain Guidance
    # =========================================================================

    def get_chain_context(self, chain_id: str) -> str:
        """Get context for a specific attack chain."""
        return self.chainer.get_chain_context(chain_id)

    def list_attack_chains(self) -> list[AttackChain]:
        """List all known attack chains."""
        return self.chainer.list_chains()

    def find_chains_for_vuln(self, vuln_id: str) -> list[AttackChain]:
        """Find attack chains that include a specific vulnerability."""
        return self.chainer.find_chains_for_vuln(vuln_id)

    def suggest_attack_chains(self, available_vulns: list[str]) -> list[AttackChain]:
        """Suggest attack chains given available vulnerabilities.

        Args:
            available_vulns: List of vulnerability IDs found in target

        Returns:
            List of applicable attack chains
        """
        return self.chainer.suggest_chains(available_vulns)

    def get_all_chain_contexts(self) -> str:
        """Get context for all attack chains."""
        return self.chainer.get_all_chain_contexts()

    # =========================================================================
    # Context Generation for LLM Prompts
    # =========================================================================

    def build_research_context(self, vuln_ids: list[str]) -> str:
        """Build comprehensive research context for LLM prompts.

        Combines detection, exploit, crafting, and chaining context
        for the specified vulnerabilities.
        """
        parts = ["# Security Research Context\n"]

        for vid in vuln_ids:
            vuln = self.kb.get(vid)
            if not vuln:
                continue

            parts.append(f"\n{'='*60}")
            parts.append(f"## {vuln.name} ({vid})")
            parts.append(f"Category: {vuln.category.value}")
            parts.append(f"Severity: {vuln.severity}")
            parts.append(f"CWE: {vuln.cwe}")
            parts.append(f"\n{vuln.description}")

            # Detection
            if vuln.detection_patterns:
                parts.append("\n### Detection Patterns:")
                for dp in vuln.detection_patterns:
                    parts.append(f"- **{dp.name}**: {dp.description}")
                    if dp.vulnerable_example:
                        parts.append(f"  Vulnerable:\n```{dp.vulnerable_example[:400]}```")

            # Exploitation
            if vuln.exploit_techniques:
                parts.append("\n### Exploit Techniques:")
                for et in vuln.exploit_techniques:
                    parts.append(f"- **{et.name}**: {et.description}")
                    if et.payloads:
                        parts.append(f"  Payloads: {', '.join(et.payloads[:3])}")
                    if et.tools:
                        parts.append(f"  Tools: {', '.join(et.tools)}")

            # Crafting
            if vuln.crafting_techniques:
                parts.append("\n### Crafting (How to introduce):")
                for ct in vuln.crafting_techniques:
                    parts.append(f"- **{ct.name}**: {ct.description}")

            # Chaining
            if vuln.chain_links:
                parts.append("\n### Chain Links:")
                for cl in vuln.chain_links:
                    parts.append(f"- {cl.chain_type} -> {cl.target_vuln}: {cl.description}")

        return "\n".join(parts)

    def build_exploit_research_prompt(self, vuln_id: str, source_code: str = "") -> str:
        """Build a complete prompt for exploit research.

        Combines vulnerability knowledge with source code context
        for LLM-driven exploit development.
        """
        vuln = self.kb.get(vuln_id)
        if not vuln:
            return f"Unknown vulnerability: {vuln_id}"

        detection_ctx = self.kb.get_detection_context(vuln_id)
        exploit_ctx = self.kb.get_exploit_context(vuln_id)

        prompt = f"""# Security Research: {vuln.name}

## Vulnerability Overview
{vuln.description}
Category: {vuln.category.value}
Severity: {vuln.severity}
CWE: {vuln.cwe}

## Detection Guidance
{detection_ctx}

## Exploitation Guidance
{exploit_ctx}

## Source Code to Analyze
```
{source_code[:8000] if source_code else "No source code provided"}
```

## Research Tasks:
1. **Identify** if this vulnerability exists in the provided code
2. **Locate** the exact vulnerable code (file, line, function)
3. **Develop** a proof-of-concept exploit
4. **Verify** the exploit works (safe, controlled testing only)
5. **Document** findings with evidence

Provide specific, actionable results with code examples.
"""
        return prompt

    def build_crafting_research_prompt(self, target_vuln_id: str, code_context: str = "") -> str:
        """Build a prompt for vulnerability crafting research.

        Asks LLM to analyze code and identify how to introduce
        a specific vulnerability type.
        """
        return self.suggest_vulnerability_crafting(target_vuln_id, code_context)

    def build_chain_research_prompt(self, available_vulns: list[str]) -> str:
        """Build a prompt for attack chain research.

        Asks LLM to identify and plan attack chains using
        discovered vulnerabilities.
        """
        chains = self.suggest_attack_chains(available_vulns)

        parts = ["# Attack Chain Research\n"]
        parts.append(f"## Available Vulnerabilities: {', '.join(available_vulns)}\n")

        if chains:
            parts.append("## Applicable Attack Chains:\n")
            for chain in chains:
                parts.append(f"\n### {chain.name}")
                parts.append(f"Severity: {chain.combined_severity}")
                parts.append(f"Difficulty: {chain.difficulty}")
                parts.append(chain.description)
                parts.append("\nChain path:")
                for i, node in enumerate(chain.nodes, 1):
                    parts.append(f"  {i}. [{node.role}] {node.vuln_name}")
                parts.append("\nExecution steps:")
                for i, step in enumerate(chain.steps, 1):
                    parts.append(f"  {i}. {step}")
        else:
            parts.append("No complete attack chains available for these vulnerabilities.")
            parts.append("Consider finding additional vulnerabilities to enable chaining.")

        parts.append("\n## Research Tasks:")
        parts.append("1. Analyze the attack chains above")
        parts.append("2. Identify the most feasible chain given the target")
        parts.append("3. Develop step-by-step exploitation plan")
        parts.append("4. Identify prerequisites and dependencies")
        parts.append("5. Suggest additional vulnerabilities to find for better chains")

        return "\n".join(parts)

    # =========================================================================
    # Investigation Support
    # =========================================================================

    def get_investigation_priorities(self) -> list[dict]:
        """Get vulnerability categories to prioritize during investigation.

        Returns categories sorted by typical impact and prevalence.
        """
        priorities = [
            {"category": VulnCategory.CODE_EXECUTION.value, "priority": 1, "reason": "RCE is highest impact"},
            {"category": VulnCategory.INJECTION.value, "priority": 2, "reason": "Injection is most common critical vuln"},
            {"category": VulnCategory.DESERIALIZATION.value, "priority": 3, "reason": "Deserialization often leads to RCE"},
            {"category": VulnCategory.AUTHENTICATION.value, "priority": 4, "reason": "Auth bypass enables all other attacks"},
            {"category": VulnCategory.NETWORK.value, "priority": 5, "reason": "SSRF enables internal network access"},
            {"category": VulnCategory.FILE_SYSTEM.value, "priority": 6, "reason": "File access can leak credentials"},
            {"category": VulnCategory.CRYPTOGRAPHY.value, "priority": 7, "reason": "Crypto flaws enable token forgery"},
            {"category": VulnCategory.CONFIGURATION.value, "priority": 8, "reason": "Misconfigs often provide easy access"},
            {"category": VulnCategory.PRIVILEGE_ESCALATION.value, "priority": 9, "reason": "Priv esc amplifies other vulns"},
            {"category": VulnCategory.CONTAINER_CLOUD.value, "priority": 10, "reason": "Cloud/container vulns have wide impact"},
            {"category": VulnCategory.SUPPLY_CHAIN.value, "priority": 11, "reason": "Supply chain affects entire org"},
            {"category": VulnCategory.DATABASE.value, "priority": 12, "reason": "DB vulns expose data"},
            {"category": VulnCategory.BUSINESS_LOGIC.value, "priority": 13, "reason": "Business logic flaws are contextual"},
            {"category": VulnCategory.RACE_CONDITION.value, "priority": 14, "reason": "Race conditions are hard to exploit"},
            {"category": VulnCategory.INFORMATION_DISCLOSURE.value, "priority": 15, "reason": "Info disclosure enables other attacks"},
        ]
        return priorities

    def get_research_plan(self, repository_path: str) -> list[dict]:
        """Generate a research plan for investigating a repository.

        Returns ordered list of research tasks.
        """
        plan = [
            {
                "phase": 1,
                "name": "Reconnaissance",
                "tasks": [
                    "Identify technology stack and frameworks",
                    "Map attack surface (endpoints, inputs, outputs)",
                    "Identify authentication and authorization mechanisms",
                    "Discover dependencies and their versions",
                ],
            },
            {
                "phase": 2,
                "name": "Vulnerability Detection",
                "tasks": [
                    "Scan for injection vulnerabilities (SQL, command, template)",
                    "Check for deserialization issues",
                    "Test for path traversal and file inclusion",
                    "Analyze authentication and session management",
                    "Review cryptographic implementations",
                    "Check for SSRF and network issues",
                    "Review configuration for insecure defaults",
                ],
            },
            {
                "phase": 3,
                "name": "Exploit Development",
                "tasks": [
                    "Develop PoC for each confirmed vulnerability",
                    "Test exploit effectiveness",
                    "Document exploitation steps",
                    "Assess actual impact",
                ],
            },
            {
                "phase": 4,
                "name": "Chain Analysis",
                "tasks": [
                    "Identify vulnerability combinations",
                    "Map potential attack chains",
                    "Develop chained exploit strategies",
                    "Assess combined impact",
                ],
            },
            {
                "phase": 5,
                "name": "Reporting",
                "tasks": [
                    "Document all findings with evidence",
                    "Provide remediation recommendations",
                    "Prioritize by risk and exploitability",
                    "Create executive summary",
                ],
            },
        ]
        return plan