"""
VOS Reporting System

Comprehensive reporting for vulnerability findings with:
- Complete reproduction steps
- Exact commands, prompts, and parameters
- Exact location of vulnerabilities
- Summary, reproduction, remediation, and impact
"""

import json
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional, Any
from dataclasses import dataclass, asdict
from enum import Enum
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.syntax import Syntax

console = Console()


class ReportType(Enum):
    """Types of reports"""
    STATIC_ANALYSIS = "static_analysis"
    DYNAMIC_TESTING = "dynamic_testing"
    SMART_CONTRACT = "smart_contract"
    EXPLOITATION = "exploitation"
    COMPREHENSIVE = "comprehensive"


class Severity(Enum):
    """Vulnerability severity levels"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class HTTPRequest:
    """Complete HTTP request details"""
    method: str  # GET, POST, PUT, DELETE, etc.
    url: str
    headers: Dict[str, str] = None
    body: Optional[str] = None
    parameters: Dict[str, Any] = None
    
    def __post_init__(self):
        if self.headers is None:
            self.headers = {}
        if self.parameters is None:
            self.parameters = {}
        if self.body is not None and not isinstance(self.body, str):
            import json
            try:
                self.body = json.dumps(self.body)
            except (TypeError, ValueError):
                self.body = str(self.body)
    
    def to_curl(self) -> str:
        """Convert to curl command"""
        cmd = f"curl -X {self.method} '{self.url}'"
        
        # Add headers
        for key, value in self.headers.items():
            cmd += f" \\\n  -H '{key}: {value}'"
        
        # Add body
        if self.body:
            cmd += f" \\\n  -d '{self.body}'"
        
        return cmd
    
    def to_string(self) -> str:
        """Convert to human-readable string"""
        lines = [f"{self.method} {self.url}"]
        
        if self.headers:
            lines.append("\nHeaders:")
            for key, value in self.headers.items():
                lines.append(f"  {key}: {value}")
        
        if self.body:
            lines.append("\nBody:")
            lines.append(self.body)
        
        if self.parameters:
            lines.append("\nParameters:")
            for key, value in self.parameters.items():
                lines.append(f"  {key}: {value}")
        
        return "\n".join(lines)


@dataclass
class HTTPResponse:
    """Complete HTTP response details"""
    status_code: int
    headers: Dict[str, str] = None
    body: Optional[str] = None
    
    def __post_init__(self):
        if self.headers is None:
            self.headers = {}
        if self.body is not None and not isinstance(self.body, str):
            import json
            try:
                self.body = json.dumps(self.body)
            except (TypeError, ValueError):
                self.body = str(self.body)
    
    def to_string(self) -> str:
        """Convert to human-readable string"""
        lines = [f"Status: {self.status_code}"]
        
        if self.headers:
            lines.append("\nHeaders:")
            for key, value in self.headers.items():
                lines.append(f"  {key}: {value}")
        
        if self.body:
            lines.append("\nBody:")
            lines.append(self.body[:1000])  # Limit to first 1000 chars
        
        return "\n".join(lines)


@dataclass
class ReproductionStep:
    """Single reproduction step"""
    step_number: int
    description: str
    command: Optional[str] = None
    expected_output: Optional[str] = None
    actual_output: Optional[str] = None
    
    # HTTP request/response details
    http_request: Optional[HTTPRequest] = None
    http_response: Optional[HTTPResponse] = None


@dataclass
class VulnerabilityFinding:
    """Complete vulnerability finding"""
    id: str
    vulnerability_type: str
    severity: Severity
    title: str
    description: str
    
    # Location
    file_path: str
    line_number: int
    function_name: Optional[str] = None
    code_snippet: Optional[str] = None
    full_function_code: Optional[str] = None  # Complete function code
    
    # Reproduction
    reproduction_steps: List[ReproductionStep] = None
    exploit_command: Optional[str] = None
    exploit_parameters: Optional[Dict[str, Any]] = None
    
    # HTTP request/response details
    http_requests: List[HTTPRequest] = None
    http_responses: List[HTTPResponse] = None
    
    # Analysis
    root_cause: Optional[str] = None
    impact: Optional[str] = None
    cvss_score: Optional[float] = None
    cwe_id: Optional[str] = None
    
    # Remediation
    remediation: Optional[str] = None
    secure_code_example: Optional[str] = None
    
    # Metadata
    discovered_at: Optional[str] = None
    confirmed: bool = False
    exploitation_successful: bool = False
    
    def __post_init__(self):
        if self.reproduction_steps is None:
            self.reproduction_steps = []
        if self.http_requests is None:
            self.http_requests = []
        if self.http_responses is None:
            self.http_responses = []
        if self.discovered_at is None:
            self.discovered_at = datetime.now().isoformat()


@dataclass
class TestSession:
    """Test session information"""
    session_id: str
    target_name: str
    start_time: str
    target_url: Optional[str] = None
    target_path: Optional[str] = None
    end_time: Optional[str] = None
    status: str = "running"
    
    # Findings
    findings: List[VulnerabilityFinding] = None
    
    # Metadata
    tool_version: str = "1.0.0"
    analysis_type: ReportType = ReportType.COMPREHENSIVE
    
    def __post_init__(self):
        if self.findings is None:
            self.findings = []


class VOSReporter:
    """
    VOS Reporting System
    
    Generates comprehensive reports with:
    - Complete reproduction steps
    - Exact commands and parameters
    - Exact vulnerability locations
    - Summary, remediation, and impact
    """
    
    def __init__(self, output_dir: str = "reports"):
        """
        Initialize reporter
        
        Args:
            output_dir: Directory to save reports
        """
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        self.console = console
        self.sessions: Dict[str, TestSession] = {}
    
    def create_session(
        self,
        target_name: str,
        target_url: Optional[str] = None,
        target_path: Optional[str] = None,
        analysis_type: ReportType = ReportType.COMPREHENSIVE
    ) -> TestSession:
        """
        Create new test session
        
        Args:
            target_name: Name of target
            target_url: Target URL (for web apps)
            target_path: Target path (for source code)
            analysis_type: Type of analysis
            
        Returns:
            TestSession object
        """
        session_id = f"{target_name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        
        session = TestSession(
            session_id=session_id,
            target_name=target_name,
            target_url=target_url,
            target_path=target_path,
            start_time=datetime.now().isoformat(),
            analysis_type=analysis_type
        )
        
        self.sessions[session_id] = session
        return session
    
    def add_finding(
        self,
        session_id: str,
        vulnerability_type: str,
        severity: Severity,
        title: str,
        description: str,
        file_path: str,
        line_number: int,
        **kwargs
    ) -> VulnerabilityFinding:
        """
        Add vulnerability finding to session
        
        Args:
            session_id: Session ID
            vulnerability_type: Type of vulnerability
            severity: Severity level
            title: Finding title
            description: Finding description
            file_path: File path
            line_number: Line number
            **kwargs: Additional finding attributes
            
        Returns:
            VulnerabilityFinding object
        """
        if session_id not in self.sessions:
            raise ValueError(f"Session {session_id} not found")
        
        finding_id = f"{vulnerability_type}_{len(self.sessions[session_id].findings) + 1}"
        
        finding = VulnerabilityFinding(
            id=finding_id,
            vulnerability_type=vulnerability_type,
            severity=severity,
            title=title,
            description=description,
            file_path=file_path,
            line_number=line_number,
            **kwargs
        )
        
        self.sessions[session_id].findings.append(finding)
        return finding
    
    def add_reproduction_step(
        self,
        session_id: str,
        finding_id: str,
        description: str,
        command: Optional[str] = None,
        expected_output: Optional[str] = None,
        actual_output: Optional[str] = None,
        http_request: Optional[HTTPRequest] = None,
        http_response: Optional[HTTPResponse] = None
    ):
        """
        Add reproduction step to finding
        
        Args:
            session_id: Session ID
            finding_id: Finding ID
            description: Step description
            command: Command to execute
            expected_output: Expected output
            actual_output: Actual output
            http_request: HTTP request details (optional)
            http_response: HTTP response details (optional)
        """
        session = self.sessions.get(session_id)
        if not session:
            raise ValueError(f"Session {session_id} not found")
        
        finding = next((f for f in session.findings if f.id == finding_id), None)
        if not finding:
            raise ValueError(f"Finding {finding_id} not found")
        
        step = ReproductionStep(
            step_number=len(finding.reproduction_steps) + 1,
            description=description,
            command=command,
            expected_output=expected_output,
            actual_output=actual_output,
            http_request=http_request,
            http_response=http_response
        )
        
        finding.reproduction_steps.append(step)
    
    def add_http_request_response(
        self,
        session_id: str,
        finding_id: str,
        request: HTTPRequest,
        response: HTTPResponse
    ):
        """
        Add HTTP request and response to finding
        
        Args:
            session_id: Session ID
            finding_id: Finding ID
            request: HTTPRequest object
            response: HTTPResponse object
        """
        session = self.sessions.get(session_id)
        if not session:
            raise ValueError(f"Session {session_id} not found")
        
        finding = next((f for f in session.findings if f.id == finding_id), None)
        if not finding:
            raise ValueError(f"Finding {finding_id} not found")
        
        finding.http_requests.append(request)
        finding.http_responses.append(response)
    
    def end_session(self, session_id: str):
        """End test session"""
        if session_id in self.sessions:
            self.sessions[session_id].end_time = datetime.now().isoformat()
            self.sessions[session_id].status = "completed"
    
    def generate_report(
        self,
        session_id: str,
        format: str = "markdown"
    ) -> str:
        """
        Generate comprehensive report
        
        Args:
            session_id: Session ID
            format: Report format (markdown, json, html)
            
        Returns:
            Report content
        """
        session = self.sessions.get(session_id)
        if not session:
            raise ValueError(f"Session {session_id} not found")
        
        if format == "json":
            return self._generate_json_report(session)
        elif format == "html":
            return self._generate_html_report(session)
        else:
            return self._generate_markdown_report(session)
    
    def save_report(
        self,
        session_id: str,
        format: str = "markdown"
    ) -> str:
        """
        Save report to file
        
        Args:
            session_id: Session ID
            format: Report format
            
        Returns:
            Report file path
        """
        session = self.sessions.get(session_id)
        if not session:
            raise ValueError(f"Session {session_id} not found")
        
        content = self.generate_report(session_id, format)
        
        ext = {"markdown": "md", "json": "json", "html": "html"}.get(format, "txt")
        filename = f"{session_id}.{ext}"
        filepath = self.output_dir / filename
        
        filepath.write_text(content)
        return str(filepath)
    
    def _generate_markdown_report(self, session: TestSession) -> str:
        """Generate markdown report"""
        lines = []
        
        # Header
        lines.append(f"# VOS Security Report: {session.target_name}")
        lines.append("")
        lines.append(f"**Session ID:** {session.session_id}")
        lines.append(f"**Analysis Type:** {session.analysis_type.value}")
        lines.append(f"**Start Time:** {session.start_time}")
        lines.append(f"**End Time:** {session.end_time or 'In progress'}")
        lines.append(f"**Status:** {session.status}")
        lines.append("")
        
        # Summary
        lines.append("## Summary")
        lines.append("")
        
        severity_counts = {}
        for finding in session.findings:
            severity_counts[finding.severity.value] = severity_counts.get(finding.severity.value, 0) + 1
        
        lines.append(f"**Total Findings:** {len(session.findings)}")
        for severity, count in sorted(severity_counts.items()):
            lines.append(f"- **{severity.upper()}:** {count}")
        lines.append("")
        
        # Findings
        lines.append("## Vulnerability Findings")
        lines.append("")
        
        for i, finding in enumerate(session.findings, 1):
            lines.append(f"### {i}. {finding.title}")
            lines.append("")
            lines.append(f"**ID:** {finding.id}")
            lines.append(f"**Type:** {finding.vulnerability_type}")
            lines.append(f"**Severity:** {finding.severity.value.upper()}")
            if finding.cvss_score:
                lines.append(f"**CVSS Score:** {finding.cvss_score}")
            if finding.cwe_id:
                lines.append(f"**CWE ID:** {finding.cwe_id}")
            lines.append(f"**Confirmed:** {'Yes' if finding.confirmed else 'No'}")
            lines.append(f"**Exploitation Successful:** {'Yes' if finding.exploitation_successful else 'No'}")
            lines.append("")
            
            # Description
            lines.append("#### Description")
            lines.append(finding.description)
            lines.append("")
            
            # Location
            lines.append("#### Location")
            lines.append(f"**File:** `{finding.file_path}`")
            lines.append(f"**Line:** {finding.line_number}")
            if finding.function_name:
                lines.append(f"**Function:** `{finding.function_name}`")
            lines.append("")
            
            if finding.code_snippet:
                lines.append("#### Code Snippet")
                lines.append("```")
                lines.append(finding.code_snippet)
                lines.append("```")
                lines.append("")
            
            if finding.full_function_code:
                lines.append("#### Complete Function Code")
                lines.append("```")
                lines.append(finding.full_function_code)
                lines.append("```")
                lines.append("")
            
            # Root Cause
            if finding.root_cause:
                lines.append("#### Root Cause")
                lines.append(finding.root_cause)
                lines.append("")
            
            # Impact
            if finding.impact:
                lines.append("#### Impact")
                lines.append(finding.impact)
                lines.append("")
            
            # Reproduction Steps
            if finding.reproduction_steps:
                lines.append("#### Reproduction Steps")
                lines.append("")
                for step in finding.reproduction_steps:
                    lines.append(f"**Step {step.step_number}:** {step.description}")
                    if step.command:
                        lines.append("")
                        lines.append("```bash")
                        lines.append(step.command)
                        lines.append("```")
                    
                    # HTTP Request details
                    if step.http_request:
                        lines.append("")
                        lines.append("**HTTP Request:**")
                        lines.append("```http")
                        lines.append(step.http_request.to_string())
                        lines.append("```")
                        
                        lines.append("")
                        lines.append("**Curl Command:**")
                        lines.append("```bash")
                        lines.append(step.http_request.to_curl())
                        lines.append("```")
                    
                    # HTTP Response details
                    if step.http_response:
                        lines.append("")
                        lines.append("**HTTP Response:**")
                        lines.append("```http")
                        lines.append(step.http_response.to_string())
                        lines.append("```")
                    
                    if step.expected_output:
                        lines.append("")
                        lines.append("**Expected Output:**")
                        lines.append("```")
                        lines.append(step.expected_output)
                        lines.append("```")
                    if step.actual_output:
                        lines.append("")
                        lines.append("**Actual Output:**")
                        lines.append("```")
                        lines.append(step.actual_output)
                        lines.append("```")
                    lines.append("")
            
            # Exploit Command
            if finding.exploit_command:
                lines.append("#### Exploit Command")
                lines.append("```bash")
                lines.append(finding.exploit_command)
                lines.append("```")
                lines.append("")
            
            if finding.exploit_parameters:
                lines.append("#### Exploit Parameters")
                lines.append("```json")
                lines.append(json.dumps(finding.exploit_parameters, indent=2))
                lines.append("```")
                lines.append("")
            
            # HTTP Requests and Responses
            if finding.http_requests or finding.http_responses:
                lines.append("#### HTTP Requests and Responses")
                lines.append("")
                
                for i, (request, response) in enumerate(zip(finding.http_requests, finding.http_responses), 1):
                    lines.append(f"**Request {i}:**")
                    lines.append("")
                    lines.append("```http")
                    lines.append(request.to_string())
                    lines.append("```")
                    lines.append("")
                    
                    lines.append(f"**Response {i}:**")
                    lines.append("")
                    lines.append("```http")
                    lines.append(response.to_string())
                    lines.append("```")
                    lines.append("")
            
            # Remediation
            if finding.remediation:
                lines.append("#### Remediation")
                lines.append(finding.remediation)
                lines.append("")
            
            if finding.secure_code_example:
                lines.append("#### Secure Code Example")
                lines.append("```")
                lines.append(finding.secure_code_example)
                lines.append("```")
                lines.append("")
            
            lines.append("---")
            lines.append("")
        
        return "\n".join(lines)
    
    def _generate_json_report(self, session: TestSession) -> str:
        """Generate JSON report"""
        report = {
            "session_id": session.session_id,
            "target_name": session.target_name,
            "target_url": session.target_url,
            "target_path": session.target_path,
            "start_time": session.start_time,
            "end_time": session.end_time,
            "status": session.status,
            "analysis_type": session.analysis_type.value,
            "tool_version": session.tool_version,
            "findings": [asdict(f) for f in session.findings]
        }
        return json.dumps(report, indent=2)
    
    def _generate_html_report(self, session: TestSession) -> str:
        """Generate HTML report"""
        # Simple HTML template
        html = f"""
<!DOCTYPE html>
<html>
<head>
    <title>VOS Security Report: {session.target_name}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        .header {{ background: #2c3e50; color: white; padding: 20px; border-radius: 5px; }}
        .finding {{ border: 1px solid #ddd; margin: 10px 0; padding: 15px; border-radius: 5px; }}
        .critical {{ border-left: 4px solid #e74c3c; }}
        .high {{ border-left: 4px solid #e67e22; }}
        .medium {{ border-left: 4px solid #f1c40f; }}
        .low {{ border-left: 4px solid #3498db; }}
        code {{ background: #f4f4f4; padding: 2px 5px; border-radius: 3px; }}
        pre {{ background: #f4f4f4; padding: 10px; border-radius: 5px; overflow-x: auto; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>VOS Security Report: {session.target_name}</h1>
        <p>Session ID: {session.session_id}</p>
        <p>Status: {session.status}</p>
    </div>
    
    <h2>Summary</h2>
    <p>Total Findings: {len(session.findings)}</p>
    
    <h2>Findings</h2>
"""
        
        for finding in session.findings:
            severity_class = finding.severity.value
            html += f"""
    <div class="finding {severity_class}">
        <h3>{finding.title}</h3>
        <p><strong>Type:</strong> {finding.vulnerability_type}</p>
        <p><strong>Severity:</strong> {finding.severity.value.upper()}</p>
        <p><strong>File:</strong> <code>{finding.file_path}</code></p>
        <p><strong>Line:</strong> {finding.line_number}</p>
        <p>{finding.description}</p>
    </div>
"""
        
        html += """
</body>
</html>
"""
        return html
    
    def list_sessions(self) -> List[Dict[str, Any]]:
        """List all sessions"""
        return [
            {
                "session_id": s.session_id,
                "target_name": s.target_name,
                "status": s.status,
                "findings_count": len(s.findings),
                "start_time": s.start_time
            }
            for s in self.sessions.values()
        ]
    
    def get_session(self, session_id: str) -> Optional[TestSession]:
        """Get session by ID"""
        return self.sessions.get(session_id)
    
    def delete_session(self, session_id: str) -> bool:
        """Delete session"""
        if session_id in self.sessions:
            del self.sessions[session_id]
            return True
        return False


# Global reporter instance
_global_reporter: Optional[VOSReporter] = None


def get_reporter(output_dir: str = "reports") -> VOSReporter:
    """Get global reporter instance"""
    global _global_reporter
    if _global_reporter is None:
        _global_reporter = VOSReporter(output_dir)
    return _global_reporter


if __name__ == "__main__":
    # Demo
    reporter = VOSReporter()
    
    # Create session
    session = reporter.create_session(
        target_name="example-app",
        target_url="http://localhost:3000"
    )
    
    # Add finding
    finding = reporter.add_finding(
        session_id=session.session_id,
        vulnerability_type="sql_injection",
        severity=Severity.CRITICAL,
        title="SQL Injection in Login",
        description="User input is directly concatenated into SQL query",
        file_path="src/auth/login.ts",
        line_number=34,
        function_name="login",
        code_snippet="const query = `SELECT * FROM users WHERE email='${email}'`",
        root_cause="User input not sanitized before SQL query",
        impact="Attacker can bypass authentication and access any account",
        cvss_score=9.8,
        cwe_id="CWE-89",
        remediation="Use parameterized queries or ORM",
        secure_code_example="const query = 'SELECT * FROM users WHERE email=?'; db.query(query, [email])",
        confirmed=True,
        exploitation_successful=True
    )
    
    # Add reproduction steps
    reporter.add_reproduction_step(
        session_id=session.session_id,
        finding_id=finding.id,
        description="Send SQL injection payload",
        command="""curl -X POST http://localhost:3000/auth/login \\
  -H "Content-Type: application/json" \\
  -d '{"email": "admin\\'--", "password": "anything"}'""",
        expected_output="Authentication bypassed",
        actual_output="Authentication bypassed - logged in as admin"
    )
    
    # End session
    reporter.end_session(session.session_id)
    
    # Generate report
    report = reporter.generate_report(session.session_id)
    print(report)