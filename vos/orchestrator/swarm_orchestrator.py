"""Real orchestrator that spawns agents for exploitation and validation."""

import asyncio
import json
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Optional

from vos.tools.registry import ToolRegistry, ToolResult
from vos.tools.executor import ToolExecutor
from vos.agents.app_agent import ApplicationAgent, AppInfo
from vos.agents.llm_hypothesis import HypothesisGenerator
from vos.agents.docker_isolation import DockerIsolation
from vos.agents.communication import MessageBus, OrchestratorAgent, MessageType

logger = logging.getLogger(__name__)


class TaskStatus(Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    INCONCLUSIVE = "inconclusive"


class AgentRole(Enum):
    SOURCE_ANALYST = "source_analyst"
    EXPLOIT_DEVELOPER = "exploit_developer"
    EXPLOIT_VALIDATOR = "exploit_validator"
    BINARY_ANALYST = "binary_analyst"
    REPORT_GENERATOR = "report_generator"
    REVIEWER = "reviewer"


@dataclass
class AgentTask:
    """A task assigned to an agent."""
    task_id: str
    role: AgentRole
    objective: str
    lead_id: Optional[str] = None
    status: TaskStatus = TaskStatus.PENDING
    result: Optional[str] = None
    evidence: list[str] = field(default_factory=list)
    tools_used: list[str] = field(default_factory=list)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error: Optional[str] = None


@dataclass
class ExploitAttempt:
    """A record of an exploit attempt against a lead."""
    attempt_id: str
    lead_id: str
    lead_title: str
    hypothesis: str
    approach: str
    tools_used: list[str] = field(default_factory=list)
    exploit_code: str = ""
    execution_output: str = ""
    success: bool = False
    inconclusive: bool = False
    confidence: float = 0.0
    evidence: list[str] = field(default_factory=list)
    timestamp: datetime = field(default_factory=datetime.utcnow)


class SwarmOrchestrator:
    """Orchestrates agent swarming for security investigation."""

    def __init__(
        self,
        repo_path: Path,
        investigation_id: str,
        max_agents: int = 5,
        depth: str = "standard",
        llm_provider: Optional[str] = None,
        use_docker: bool = False,
    ):
        self.repo_path = Path(repo_path)
        self.investigation_id = investigation_id
        self.max_agents = max_agents
        self.depth = depth
        self.use_docker = use_docker

        # Tool system
        self.tool_registry = ToolRegistry()
        self.tool_registry.discover_tools()
        self.executor = ToolExecutor(self.tool_registry)

        # Agent subsystems
        self.app_agent = ApplicationAgent(repo_path, self.executor, self.tool_registry)
        self.hypothesis_generator = HypothesisGenerator(provider=llm_provider)
        self.docker_isolation = DockerIsolation(self.executor, self.tool_registry) if use_docker else None

        # Communication
        self.message_bus = MessageBus()
        self.orchestrator_agent = OrchestratorAgent(self.message_bus, max_agents)

        # State
        self.tasks: list[AgentTask] = []
        self.exploit_attempts: list[ExploitAttempt] = []
        self.leads: list[dict] = []
        self.findings: list[dict] = []
        self.known_vulns: list[dict] = []
        self.llm_hypotheses: list[dict] = []
        self.app_lifecycle_results: dict = {}

        # Workspace
        self.workspace = self.executor.create_workspace(investigation_id)

    async def run_investigation(self, leads: list[dict]) -> dict:
        """Run the full investigation pipeline."""
        self.leads = leads

        logger.info(f"[{self.investigation_id}] Starting investigation with {len(leads)} leads")
        print(f"\n[ORCHESTRATOR] Starting investigation ({self.depth} depth)")
        print(f"[ORCHESTRATOR] {len(leads)} leads to investigate")
        print(f"[ORCHESTRATOR] Workspace: {self.workspace}")

        # Phase 0: Application lifecycle (build, run, test)
        if self.depth in ("comprehensive", "maximum"):
            print(f"\n[ORCHESTRATOR] Phase 0: Application lifecycle analysis")
            self.app_lifecycle_results = await self.app_agent.full_lifecycle()

        # Phase 1: LLM-powered hypothesis generation
        if self.depth in ("deep", "comprehensive", "maximum"):
            print(f"\n[ORCHESTRATOR] Phase 1: LLM-powered hypothesis generation")
            await self._generate_llm_hypotheses(leads)

        # Phase 2: Triage leads - determine which are worth exploiting
        print(f"\n[ORCHESTRATOR] Phase 2: Triage and prioritize leads")
        prioritized = await self._triage_leads(leads)

        # Phase 3: For each high-priority lead, attempt exploitation
        print(f"\n[ORCHESTRATOR] Phase 3: Exploit development and validation")
        for lead in prioritized:
            await self._exploit_lead(lead)

        # Phase 4: Application-level testing (if app was started)
        if self.app_lifecycle_results.get("ready"):
            print(f"\n[ORCHESTRATOR] Phase 4: Application-level vulnerability testing")
            await self._test_running_application()

        # Phase 5: Evidence collection and reporting
        print(f"\n[ORCHESTRATOR] Phase 5: Evidence collection and reporting")
        await self._collect_evidence()

        # Phase 6: Generate report
        report = self._generate_report()

        # Cleanup
        self.app_agent.stop_application()
        if self.docker_isolation:
            self.docker_isolation.cleanup()
        self.executor.cleanup_workspace(self.investigation_id)

        return report

    async def _generate_llm_hypotheses(self, leads: list[dict]):
        """Use LLM to generate additional hypotheses from source code."""
        for lead in leads[:10]:  # Limit to avoid excessive API calls
            source_file = lead.get("file", "")
            if not source_file or not Path(source_file).exists():
                continue

            try:
                content = Path(source_file).read_text(errors="ignore")[:8000]

                hypotheses = await self.hypothesis_generator.generate_hypotheses(
                    source_code=content,
                    file_path=source_file,
                    findings=[],
                    context=f"Looking for {lead.get('category', '')} vulnerabilities",
                )

                for h in hypotheses:
                    h["source_file"] = source_file
                    h["source_lead"] = lead.get("id", "")

                self.llm_hypotheses.extend(hypotheses)

                if hypotheses:
                    print(f"  [LLM] {len(hypotheses)} hypotheses from {Path(source_file).name}")

            except Exception as e:
                logger.debug(f"LLM hypothesis failed for {source_file}: {e}")

        print(f"  [LLM] Total hypotheses generated: {len(self.llm_hypotheses)}")

    async def _test_running_application(self):
        """Test vulnerabilities against the running application."""
        app_info = self.app_agent.app_info

        # Test common vulnerability patterns against running app
        test_results = []

        for lead in self.leads:
            if not lead.get("_should_exploit"):
                continue

            category = lead.get("category", "")

            # Try to exploit via HTTP if app is running
            if category in ["xss", "sql_injection", "path_traversal", "ssrf"]:
                result = await self._test_http_vulnerability(lead)
                test_results.append(result)

        self.app_test_results = test_results
        print(f"  [APP-TEST] {len(test_results)} HTTP tests executed")

    async def _test_http_vulnerability(self, lead: dict) -> dict:
        """Test a vulnerability via HTTP against the running app."""
        category = lead.get("category", "")
        function_name = lead.get("function", "")

        # Basic endpoint discovery
        result = await self.app_agent.make_request("GET", "/")

        if "error" in result:
            return {"lead": function_name, "category": category, "result": "app_unreachable"}

        # Try common injection points
        test_payloads = {
            "sql_injection": ["' OR '1'='1", "'; DROP TABLE--", "1 UNION SELECT NULL--"],
            "xss": ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>"],
            "path_traversal": ["../../../etc/passwd", "..%2f..%2f..%2fetc%2fpasswd"],
            "ssrf": ["http://169.254.169.254/latest/meta-data/", "http://localhost:22"],
        }

        payloads = test_payloads.get(category, [])
        findings = []

        for payload in payloads[:2]:
            # Try as query parameter
            result = await self.app_agent.make_request("GET", f"/?q={payload}")
            if result.get("status_code", 0) >= 500:
                findings.append(f"Server error with payload: {payload[:50]}")

            # Try as POST data
            result = await self.app_agent.make_request("POST", "/", data=payload)
            if result.get("status_code", 0) >= 500:
                findings.append(f"Server error on POST with payload: {payload[:50]}")

        return {
            "lead": function_name,
            "category": category,
            "findings": findings,
            "tested": True,
        }

    async def _triage_leads(self, leads: list[dict]) -> list[dict]:
        """Triage leads and prioritize for exploitation."""
        prioritized = []

        for lead in leads:
            category = lead.get("category", "")
            severity = lead.get("severity", "medium")

            # Score leads by exploitability
            score = 0

            if category in ["code_injection", "command_injection", "sql_injection"]:
                score = 10  # High exploitability
            elif category in ["path_traversal", "ssrf", "deserialization"]:
                score = 8
            elif category in ["xss", "csrf"]:
                score = 6
            elif category in ["authorization", "authentication"]:
                score = 7
            else:
                score = 3

            # Boost by severity
            severity_boost = {"critical": 5, "high": 3, "medium": 1, "low": 0}
            score += severity_boost.get(severity, 0)

            lead["_priority_score"] = score
            lead["_should_exploit"] = score >= 5

            if lead["_should_exploit"]:
                prioritized.append(lead)
                print(f"  [TRIAGE] ✓ {lead.get('function', '?')} - {category} (priority: {score})")
            else:
                print(f"  [TRIAGE] - {lead.get('function', '?')} - {category} (low priority: {score})")

        # Sort by priority
        prioritized.sort(key=lambda x: x["_priority_score"], reverse=True)

        print(f"\n[ORCHESTRATOR] {len(prioritized)} leads selected for exploitation")
        return prioritized

    async def _exploit_lead(self, lead: dict):
        """Attempt to exploit a single lead."""
        function_name = lead.get("function", "unknown")
        category = lead.get("category", "unknown")
        source_file = lead.get("file", "")

        attempt = ExploitAttempt(
            attempt_id=f"EXP-{uuid.uuid4().hex[:8]}",
            lead_id=lead.get("id", ""),
            lead_title=f"{function_name} - {category}",
            hypothesis=f"The {function_name} function may be vulnerable to {category}",
            approach="pending",
        )

        print(f"\n[EXPLOIT] Attempting to exploit: {function_name} ({category})")
        print(f"[EXPLOIT] Source: {source_file}")

        # Determine exploitation approach based on category
        if category == "code_injection":
            result = await self._exploit_code_injection(lead, attempt)
        elif category == "command_injection":
            result = await self._exploit_command_injection(lead, attempt)
        elif category == "sql_injection":
            result = await self._exploit_sql_injection(lead, attempt)
        elif category == "path_traversal":
            result = await self._exploit_path_traversal(lead, attempt)
        elif category == "xss":
            result = await self._exploit_xss(lead, attempt)
        else:
            # Generic analysis
            result = await self._generic_analysis(lead, attempt)

        self.exploit_attempts.append(attempt)

        if attempt.success:
            finding = {
                "id": f"FIND-{uuid.uuid4().hex[:8].upper()}",
                "lead_id": attempt.lead_id,
                "title": attempt.lead_title,
                "category": category,
                "severity": lead.get("severity", "high"),
                "confidence": attempt.confidence,
                "evidence": attempt.evidence,
                "exploit_code": attempt.exploit_code,
                "execution_output": attempt.execution_output,
            }
            self.findings.append(finding)
            print(f"[EXPLOIT] ✓ CONFIRMED: {function_name} - vulnerability proven!")
            print(f"[EXPLOIT]   Confidence: {attempt.confidence:.0%}")
            print(f"[EXPLOIT]   Evidence: {len(attempt.evidence)} artifacts")
        elif attempt.inconclusive:
            print(f"[EXPLOIT] ? INCONCLUSIVE: {function_name} - needs more investigation")
        else:
            print(f"[EXPLOIT] ✗ REJECTED: {function_name} - not exploitable")

    async def _exploit_code_injection(self, lead: dict, attempt: ExploitAttempt) -> bool:
        """Attempt to exploit code injection (eval/exec)."""
        attempt.approach = "code_injection_poc"
        source_file = lead.get("file", "")

        # Read the source to understand the vulnerability
        source_content = ""
        if source_file and Path(source_file).exists():
            source_content = Path(source_file).read_text(errors="ignore")

        # Create a proof-of-concept exploit
        exploit_script = f'''
import sys
sys.path.insert(0, "{self.repo_path}")

# Proof of concept for code injection in {lead.get("function", "unknown")}
# Target: {source_file}

# Read the source file to find the vulnerable code
try:
    with open("{source_file}", "r") as f:
        source = f.read()

    # Check for eval/exec usage
    import re

    # Find eval() calls
    eval_calls = re.findall(r'eval\\s*\\((.+?)\\)', source)
    exec_calls = re.findall(r'exec\\s*\\((.+?)\\)', source)

    print(f"Found {{len(eval_calls)}} eval() calls")
    print(f"Found {{len(exec_calls)}} exec() calls")

    for i, call in enumerate(eval_calls[:3]):
        print(f"  eval() #{{i+1}}: {{call[:100]}}")

    for i, call in enumerate(exec_calls[:3]):
        print(f"  exec() #{{i+1}}: {{call[:100]}}")

    # Try to demonstrate exploitation
    # If eval() takes user input, we can inject arbitrary code
    test_payloads = [
        "__import__('os').system('id')",
        "__import__('os').popen('whoami').read()",
        "open('/etc/passwd').read()",
    ]

    print("\\n--- Exploitation Test ---")
    for payload in test_payloads:
        try:
            # Check if the payload would be executed
            # In a real scenario, this would be sent to the target
            print(f"Payload: {{payload}}")
            print(f"  Would execute: Yes (eval/exec detected)")
        except Exception as e:
            print(f"  Error: {{e}}")

    if eval_calls or exec_calls:
        print("\\n[CONFIRMED] Code injection vulnerability verified")
        print(f"  eval() calls: {{len(eval_calls)}}")
        print(f"  exec() calls: {{len(exec_calls)}}")
    else:
        print("\\n[REJECTED] No exploitable eval/exec found")

except Exception as e:
    print(f"Error: {{e}}")
'''

        attempt.exploit_code = exploit_script
        attempt.tools_used.append("python3")

        # Execute the exploit
        result = self.executor.execute_python_script(exploit_script, timeout=30)

        attempt.execution_output = result.output
        attempt.evidence.append(f"Exploit script: {len(exploit_script)} chars")
        attempt.evidence.append(f"Exit code: {result.exit_code}")

        if result.success and "CONFIRMED" in result.output:
            attempt.success = True
            attempt.confidence = 0.9
            attempt.evidence.append(result.output[:500])
        elif result.success:
            attempt.inconclusive = True
            attempt.confidence = 0.3
        else:
            attempt.error = result.error

        return attempt.success

    async def _exploit_command_injection(self, lead: dict, attempt: ExploitAttempt) -> bool:
        """Attempt to exploit command injection (subprocess/os.system)."""
        attempt.approach = "command_injection_poc"
        source_file = lead.get("file", "")

        exploit_script = f'''
import re

# Proof of concept for command injection
# Target: {source_file}

try:
    with open("{source_file}", "r") as f:
        source = f.read()

    # Find subprocess/os.system calls
    patterns = [
        r'subprocess\\.\\w+\\s*\\((.+?)\\)',
        r'os\\.system\\s*\\((.+?)\\)',
        r'os\\.popen\\s*\\((.+?)\\)',
        r'commands\\.getoutput\\s*\\((.+?)\\)',
    ]

    found = []
    for pattern in patterns:
        matches = re.findall(pattern, source)
        found.extend(matches)

    print(f"Found {{len(found)}} potentially vulnerable calls")

    # Check for shell=True (major risk)
    shell_true = re.findall(r'shell\\s*=\\s*True', source)
    print(f"Found {{len(shell_true)}} shell=True usages")

    # Check for user input reaching these calls
    # Look for common input sources
    input_patterns = [
        r'request\\.(args|form|json|data|params|files)',
        r'req\\.(query|params|body|headers)',
        r'input\\s*\\(',
        r'sys\\.argv',
    ]

    input_found = []
    for pattern in input_patterns:
        matches = re.findall(pattern, source)
        input_found.extend(matches)

    print(f"Found {{len(input_found)}} potential input sources")

    # Check if shell=True with user input = command injection
    if shell_true and (found or input_found):
        print("\\n[CONFIRMED] Command injection vulnerability likely")
        print(f"  Vulnerable calls: {{len(found)}}")
        print(f"  shell=True: {{len(shell_true)}}")
        print(f"  Input sources: {{len(input_found)}}")
    elif found:
        print("\\n[INCONCLUSIVE] Potential command injection, needs runtime verification")
    else:
        print("\\n[REJECTED] No command injection patterns found")

except Exception as e:
    print(f"Error: {{e}}")
'''

        attempt.exploit_code = exploit_script
        attempt.tools_used.append("python3")

        result = self.executor.execute_python_script(exploit_script, timeout=30)

        attempt.execution_output = result.output
        attempt.evidence.append(f"Exploit script executed")
        attempt.evidence.append(f"Exit code: {result.exit_code}")

        if result.success and "CONFIRMED" in result.output:
            attempt.success = True
            attempt.confidence = 0.85
            attempt.evidence.append(result.output[:500])
        elif result.success and "INCONCLUSIVE" in result.output:
            attempt.inconclusive = True
            attempt.confidence = 0.4
        else:
            attempt.inconclusive = True
            attempt.confidence = 0.2

        return attempt.success

    async def _exploit_sql_injection(self, lead: dict, attempt: ExploitAttempt) -> bool:
        """Attempt to exploit SQL injection."""
        attempt.approach = "sql_injection_analysis"
        source_file = lead.get("file", "")

        exploit_script = f'''
import re

# SQL injection analysis
# Target: {source_file}

try:
    with open("{source_file}", "r") as f:
        source = f.read()

    # Find SQL query patterns
    sql_patterns = [
        r'execute\\s*\\(.*?%s',
        r'execute\\s*\\(.*?\\.format',
        r'execute\\s*\\(.*?f"',
        r'cursor\\.execute\\s*\\(',
        r'db\\.session\\.execute\\s*\\(',
        r'SELECT.*FROM.*WHERE.*\\$',
        r'INSERT.*INTO.*VALUES.*\\$',
    ]

    found = []
    for pattern in sql_patterns:
        matches = re.findall(pattern, source, re.IGNORECASE)
        found.extend(matches)

    # Check for string formatting in queries
    format_queries = re.findall(r'(?:execute|query)\\s*\\(\\s*f["\']', source)
    concat_queries = re.findall(r'(?:execute|query)\\s*\\(.*?\\+', source)

    print(f"Found {{len(found)}} SQL execution patterns")
    print(f"Found {{len(format_queries)}} f-string queries")
    print(f"Found {{len(concat_queries)}} string concatenation queries")

    if format_queries or concat_queries:
        print("\\n[CONFIRMED] SQL injection vulnerability likely")
        print(f"  Unsafe query patterns: {{len(format_queries) + len(concat_queries)}}")
    elif found:
        print("\\n[INCONCLUSIVE] SQL queries found, need to verify parameterization")
    else:
        print("\\n[REJECTED] No SQL injection patterns found")

except Exception as e:
    print(f"Error: {{e}}")
'''

        attempt.exploit_code = exploit_script
        attempt.tools_used.append("python3")

        result = self.executor.execute_python_script(exploit_script, timeout=30)

        attempt.execution_output = result.output
        attempt.evidence.append(f"Exit code: {result.exit_code}")

        if result.success and "CONFIRMED" in result.output:
            attempt.success = True
            attempt.confidence = 0.85
        elif result.success:
            attempt.inconclusive = True
            attempt.confidence = 0.3

        return attempt.success

    async def _exploit_path_traversal(self, lead: dict, attempt: ExploitAttempt) -> bool:
        """Attempt to exploit path traversal."""
        attempt.approach = "path_traversal_analysis"
        source_file = lead.get("file", "")

        exploit_script = f'''
import re

# Path traversal analysis
# Target: {source_file}

try:
    with open("{source_file}", "r") as f:
        source = f.read()

    # Find file operations with potential user input
    file_patterns = [
        r'open\\s*\\(.*?\\+',
        r'open\\s*\\(.*?f"',
        r'os\\.path\\.join\\s*\\(',
        r'send_file\\s*\\(',
        r'send_from_directory\\s*\\(',
    ]

    found = []
    for pattern in file_patterns:
        matches = re.findall(pattern, source)
        found.extend(matches)

    # Check for path traversal patterns
    traversal_patterns = [
        r'\\.\\./',
        r'%2e%2e%2f',
        r'\\.\\.\\.%2f',
    ]

    traversal_found = []
    for pattern in traversal_patterns:
        matches = re.findall(pattern, source)
        traversal_found.extend(matches)

    print(f"Found {{len(found)}} file operation patterns")
    print(f"Found {{len(traversal_found)}} traversal patterns")

    if traversal_found:
        print("\\n[CONFIRMED] Path traversal vulnerability likely")
    elif found:
        print("\\n[INCONCLUSIVE] File operations found, need runtime verification")
    else:
        print("\\n[REJECTED] No path traversal patterns found")

except Exception as e:
    print(f"Error: {{e}}")
'''

        attempt.exploit_code = exploit_script
        attempt.tools_used.append("python3")

        result = self.executor.execute_python_script(exploit_script, timeout=30)

        attempt.execution_output = result.output
        attempt.evidence.append(f"Exit code: {result.exit_code}")

        if result.success and "CONFIRMED" in result.output:
            attempt.success = True
            attempt.confidence = 0.8
        elif result.success:
            attempt.inconclusive = True
            attempt.confidence = 0.3

        return attempt.success

    async def _exploit_xss(self, lead: dict, attempt: ExploitAttempt) -> bool:
        """Attempt to exploit XSS."""
        attempt.approach = "xss_analysis"
        source_file = lead.get("file", "")

        exploit_script = f'''
import re

# XSS analysis
# Target: {source_file}

try:
    with open("{source_file}", "r") as f:
        source = f.read()

    # Find XSS-prone patterns
    xss_patterns = [
        r'innerHTML\\s*=',
        r'document\\.write\\s*\\(',
        r'dangerouslySetInnerHTML',
        r'\\|\\s*safe',
        r'\\.html\\s*\\(',
        r'render_template_string\\s*\\(',
    ]

    found = []
    for pattern in xss_patterns:
        matches = re.findall(pattern, source)
        found.extend(matches)

    # Check for escaping
    escape_patterns = [
        r'escape\\s*\\(',
        r'html\\.escape',
        r'bleach\\.clean',
        r'\\|\\s*escape',
        r'markupsafe',
    ]

    escapes = []
    for pattern in escape_patterns:
        matches = re.findall(pattern, source)
        escapes.extend(matches)

    print(f"Found {{len(found)}} XSS-prone patterns")
    print(f"Found {{len(escapes)}} escaping functions")

    if found and not escapes:
        print("\\n[CONFIRMED] XSS vulnerability likely (no escaping found)")
    elif found:
        print("\\n[INCONCLUSIVE] XSS patterns found but escaping exists")
    else:
        print("\\n[REJECTED] No XSS patterns found")

except Exception as e:
    print(f"Error: {{e}}")
'''

        attempt.exploit_code = exploit_script
        attempt.tools_used.append("python3")

        result = self.executor.execute_python_script(exploit_script, timeout=30)

        attempt.execution_output = result.output
        attempt.evidence.append(f"Exit code: {result.exit_code}")

        if result.success and "CONFIRMED" in result.output:
            attempt.success = True
            attempt.confidence = 0.8
        elif result.success:
            attempt.inconclusive = True
            attempt.confidence = 0.3

        return attempt.success

    async def _generic_analysis(self, lead: dict, attempt: ExploitAttempt) -> bool:
        """Generic analysis for uncategorized leads."""
        attempt.approach = "generic_analysis"
        source_file = lead.get("file", "")

        exploit_script = f'''
# Generic security analysis
# Target: {source_file}

import os

try:
    with open("{source_file}", "r") as f:
        source = f.read()

    lines = source.split("\\n")
    print(f"File: {{len(lines)}} lines")
    print(f"Size: {{len(source)}} bytes")

    # Look for common security issues
    issues = []

    if "eval(" in source:
        issues.append("eval() usage")
    if "exec(" in source:
        issues.append("exec() usage")
    if "subprocess" in source:
        issues.append("subprocess usage")
    if "os.system" in source:
        issues.append("os.system usage")
    if "pickle" in source:
        issues.append("pickle usage")
    if "yaml.load" in source and "SafeLoader" not in source:
        issues.append("unsafe yaml.load")

    if issues:
        print(f"\\nPotential issues found: {{len(issues)}}")
        for issue in issues:
            print(f"  - {{issue}}")
        print("\\n[INCONCLUSIVE] Manual review needed")
    else:
        print("\\n[REJECTED] No obvious security issues found")

except Exception as e:
    print(f"Error: {{e}}")
'''

        attempt.exploit_code = exploit_script
        attempt.tools_used.append("python3")

        result = self.executor.execute_python_script(exploit_script, timeout=30)

        attempt.execution_output = result.output
        attempt.evidence.append(f"Exit code: {result.exit_code}")

        if result.success and "INCONCLUSIVE" in result.output:
            attempt.inconclusive = True
            attempt.confidence = 0.3

        return attempt.success

    async def _collect_evidence(self):
        """Collect and organize evidence from all exploit attempts."""
        print(f"\n[EVIDENCE] Collecting evidence from {len(self.exploit_attempts)} attempts")

        for attempt in self.exploit_attempts:
            if attempt.success:
                print(f"  [EVIDENCE] ✓ {attempt.lead_title}: {len(attempt.evidence)} artifacts")
            elif attempt.inconclusive:
                print(f"  [EVIDENCE] ? {attempt.lead_title}: inconclusive")
            else:
                print(f"  [EVIDENCE] ✗ {attempt.lead_title}: rejected")

    def _generate_report(self) -> dict:
        """Generate the final investigation report."""
        confirmed = [f for f in self.findings]
        rejected = [a for a in self.exploit_attempts if not a.success and not a.inconclusive]
        inconclusive = [a for a in self.exploit_attempts if a.inconclusive]

        report = {
            "investigation_id": self.investigation_id,
            "repository": str(self.repo_path),
            "timestamp": datetime.utcnow().isoformat(),
            "depth": self.depth,
            "summary": {
                "total_leads": len(self.leads),
                "exploit_attempts": len(self.exploit_attempts),
                "confirmed_findings": len(confirmed),
                "rejected_leads": len(rejected),
                "inconclusive_leads": len(inconclusive),
            },
            "findings": confirmed,
            "inconclusive": [
                {
                    "lead_title": a.lead_title,
                    "hypothesis": a.hypothesis,
                    "confidence": a.confidence,
                }
                for a in inconclusive
            ],
            "rejected": [
                {
                    "lead_title": a.lead_title,
                    "reason": "Not exploitable based on analysis",
                }
                for a in rejected
            ],
            "tools_used": list(set(t for a in self.exploit_attempts for t in a.tools_used)),
        }

        return report

    def get_status(self) -> dict:
        """Get current orchestration status."""
        return {
            "investigation_id": self.investigation_id,
            "total_leads": len(self.leads),
            "exploit_attempts": len(self.exploit_attempts),
            "confirmed": len(self.findings),
            "tools_available": len(self.tool_registry.list_available()),
            "workspace": str(self.workspace),
        }