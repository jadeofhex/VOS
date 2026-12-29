"""Unit tests for RuntimeTestingAgent."""

import pytest
from pathlib import Path
from vos.agents.runtime_tester import (
    RuntimeTestingAgent,
    TargetType,
    ExploitStatus,
    SeverityAssessment,
    AttackSurface,
    ExploitAttempt,
    ConfirmedVulnerability,
    RuntimeTestReport,
)
from vos.agents.base import AgentType, AgentState, AgentContext


class TestRuntimeTestingAgent:
    """Test RuntimeTestingAgent functionality."""

    def test_agent_creation(self):
        """Test agent can be created with proper context."""
        context = AgentContext(
            investigation_id="test-123",
            task_id="task-456",
            repository_path="/tmp/test_repo",
        )
        
        agent = RuntimeTestingAgent(
            agent_id="test-agent",
            objective="Test objective",
            context=context,
        )
        
        assert agent.agent_id == "test-agent"
        assert agent.agent_type == AgentType.TESTING
        assert agent.objective == "Test objective"
        assert agent.context.investigation_id == "test-123"
        assert agent.knowledge is not None
        assert agent.knowledge.kb.get_stats()["total_vulnerabilities"] > 0

    def test_target_type_detection(self):
        """Test target type detection logic."""
        from vos.agents.app_agent import AppInfo
        
        context = AgentContext(
            investigation_id="test-123",
            task_id="task-456",
            repository_path="/tmp/test_repo",
        )
        
        agent = RuntimeTestingAgent("test-agent", "Test", context)
        
        # Test Flask detection
        app_info = AppInfo(framework="flask", port=5000)
        assert agent._detect_target_type(app_info) == TargetType.HTTP_WEB
        
        # Test Express detection
        app_info = AppInfo(framework="express", port=3000)
        assert agent._detect_target_type(app_info) == TargetType.HTTP_WEB
        
        # Test CLI tool detection
        app_info = AppInfo(entry_point="cli.py", port=None)
        assert agent._detect_target_type(app_info) == TargetType.CLI_TOOL
        
        # Test GraphQL detection
        app_info = AppInfo(readme_content="This app uses GraphQL for APIs")
        assert agent._detect_target_type(app_info) == TargetType.GRAPHQL

    def test_protocol_handler_creation(self):
        """Test protocol handler creation."""
        from vos.agents.app_agent import AppInfo
        
        context = AgentContext(
            investigation_id="test-123",
            task_id="task-456",
            repository_path="/tmp/test_repo",
        )
        
        agent = RuntimeTestingAgent("test-agent", "Test", context)
        agent.report.target_type = TargetType.HTTP_WEB
        
        app_info = AppInfo(host="127.0.0.1", port=8080)
        handler = agent._create_handler(app_info)
        
        from vos.agents.runtime_tester import HTTPHandler
        assert isinstance(handler, HTTPHandler)
        assert handler.base_url == "http://127.0.0.1:8080"

    def test_vulnerability_matching(self):
        """Test vulnerability matching for attack surfaces."""
        context = AgentContext(
            investigation_id="test-123",
            task_id="task-456",
            repository_path="/tmp/test_repo",
        )
        
        agent = RuntimeTestingAgent("test-agent", "Test", context)
        
        # Create a test surface
        surface = AttackSurface(
            id="test-surface",
            target_type=TargetType.HTTP_WEB,
            endpoint="/api/test",
            method="GET",
        )
        
        # Get all vulnerabilities
        all_vulns = agent.knowledge.list_all_vulnerabilities()
        
        # Find relevant vulnerabilities
        relevant = agent._find_relevant_vulns(surface, all_vulns)
        
        # Should find injection-related vulns for HTTP targets
        assert len(relevant) > 0
        assert any(v.category.value == "injection" for v in relevant)

    def test_payload_generation(self):
        """Test payload generation for different vulnerability types."""
        context = AgentContext(
            investigation_id="test-123",
            task_id="task-456",
            repository_path="/tmp/test_repo",
        )
        
        agent = RuntimeTestingAgent("test-agent", "Test", context)
        
        # Test command injection payload
        cmd_vuln = agent.knowledge.get_vulnerability("command_injection")
        assert cmd_vuln is not None
        
        surface = AttackSurface(
            id="test-surface",
            target_type=TargetType.HTTP_WEB,
            endpoint="/api/exec",
        )
        
        payload = agent._generate_payload(cmd_vuln, surface)
        assert len(payload) > 0

    def test_exploit_success_detection(self):
        """Test exploit success detection logic."""
        context = AgentContext(
            investigation_id="test-123",
            task_id="task-456",
            repository_path="/tmp/test_repo",
        )
        
        agent = RuntimeTestingAgent("test-agent", "Test", context)
        
        # Test command injection detection
        cmd_vuln = agent.knowledge.get_vulnerability("command_injection")
        
        result = {
            "status_code": 200,
            "body": "uid=0(root) gid=0(root) groups=0(root)",
        }
        
        assert agent._check_exploit_success(result, cmd_vuln) is True
        
        # Test failed exploit
        result = {
            "status_code": 403,
            "body": "Access denied",
        }
        
        assert agent._check_exploit_success(result, cmd_vuln) is False

    def test_severity_assessment(self):
        """Test severity assessment logic."""
        context = AgentContext(
            investigation_id="test-123",
            task_id="task-456",
            repository_path="/tmp/test_repo",
        )
        
        agent = RuntimeTestingAgent("test-agent", "Test", context)
        
        # Test critical vulnerability
        critical_vuln = agent.knowledge.get_vulnerability("command_injection")
        result = {"success": True}
        
        severity = agent._assess_severity(critical_vuln, result)
        assert severity == SeverityAssessment.CRITICAL
        
        # Test medium vulnerability
        medium_vuln = agent.knowledge.get_vulnerability("info_disclosure")
        if medium_vuln:
            severity = agent._assess_severity(medium_vuln, result)
            assert severity in [SeverityAssessment.MEDIUM, SeverityAssessment.LOW]

    def test_impact_assessment(self):
        """Test security impact assessment."""
        context = AgentContext(
            investigation_id="test-123",
            task_id="task-456",
            repository_path="/tmp/test_repo",
        )
        
        agent = RuntimeTestingAgent("test-agent", "Test", context)
        
        vuln = agent.knowledge.get_vulnerability("command_injection")
        result = {"success": True, "body": "uid=0(root)"}
        
        impact = agent._assess_impact(vuln, result)
        assert len(impact) > 0
        assert "compromise" in impact.lower() or "execution" in impact.lower()

    def test_report_generation(self):
        """Test report generation."""
        context = AgentContext(
            investigation_id="test-123",
            task_id="task-456",
            repository_path="/tmp/test_repo",
        )
        
        agent = RuntimeTestingAgent("test-agent", "Test", context)
        
        # Add some test data
        agent.report.attack_surfaces = [
            AttackSurface(
                id="surface-1",
                target_type=TargetType.HTTP_WEB,
                endpoint="/api/test",
                method="GET",
            )
        ]
        
        agent.report.exploit_attempts = [
            ExploitAttempt(
                id="attempt-1",
                surface_id="surface-1",
                vulnerability_id="command_injection",
                vulnerability_name="OS Command Injection",
                payload="; id #",
                status=ExploitStatus.CONFIRMED,
                confirmed=True,
                severity_assessment=SeverityAssessment.CRITICAL,
                confidence=0.9,
            )
        ]
        
        agent.report.confirmed_vulnerabilities = [
            ConfirmedVulnerability(
                id="vuln-1",
                vulnerability_id="command_injection",
                vulnerability_name="OS Command Injection",
                target_type=TargetType.HTTP_WEB,
                endpoint="/api/test",
                severity=SeverityAssessment.CRITICAL,
                security_impact="Remote code execution",
                exploitation_steps=["Step 1", "Step 2"],
                payload="; id #",
                evidence=["Evidence 1"],
                confidence=0.9,
            )
        ]
        
        # Build summary
        agent._build_summary()
        
        assert agent.report.summary["total_attack_surfaces"] == 1
        assert agent.report.summary["total_exploit_attempts"] == 1
        assert agent.report.summary["confirmed_vulnerabilities"] == 1
        assert agent.report.summary["severity_breakdown"]["critical"] == 1

    def test_targeted_testing_api(self):
        """Test targeted testing public API."""
        import asyncio
        
        context = AgentContext(
            investigation_id="test-123",
            task_id="task-456",
            repository_path="/tmp/test_repo",
        )
        
        agent = RuntimeTestingAgent("test-agent", "Test", context)
        
        # Add a test surface
        agent.report.attack_surfaces = [
            AttackSurface(
                id="surface-1",
                target_type=TargetType.HTTP_WEB,
                endpoint="/api/test",
                method="GET",
            )
        ]
        
        # Test that the API exists and has correct signature
        assert hasattr(agent, 'run_targeted_test')
        assert hasattr(agent, 'test_multiple_vulnerabilities')
        
        # Note: Actual execution would require a running app
        # This just verifies the API is accessible


class TestProtocolHandlers:
    """Test protocol handler functionality."""

    def test_http_handler_initialization(self):
        """Test HTTP handler initialization."""
        from vos.agents.app_agent import AppInfo
        from vos.agents.runtime_tester import HTTPHandler
        
        app_info = AppInfo(host="127.0.0.1", port=8080)
        handler = HTTPHandler(app_info)
        
        assert handler.base_url == "http://127.0.0.1:8080"
        assert handler.app_info == app_info

    def test_cli_handler_initialization(self):
        """Test CLI handler initialization."""
        from vos.agents.app_agent import AppInfo
        from vos.agents.runtime_tester import CLIHandler
        
        app_info = AppInfo()
        repo_path = Path("/tmp/test")
        handler = CLIHandler(app_info, repo_path)
        
        assert handler.repo_path == repo_path

    def test_graphql_handler_initialization(self):
        """Test GraphQL handler initialization."""
        from vos.agents.app_agent import AppInfo
        from vos.agents.runtime_tester import GraphQLHandler
        
        app_info = AppInfo(host="127.0.0.1", port=3000)
        handler = GraphQLHandler(app_info)
        
        assert handler.base_url == "http://127.0.0.1:3000"


class TestDataModels:
    """Test data model functionality."""

    def test_attack_surface_creation(self):
        """Test AttackSurface dataclass."""
        surface = AttackSurface(
            id="test-1",
            target_type=TargetType.HTTP_WEB,
            endpoint="/api/test",
            method="POST",
            parameters=[{"name": "input", "type": "string"}],
            input_vectors=["http_body"],
        )
        
        assert surface.id == "test-1"
        assert surface.target_type == TargetType.HTTP_WEB
        assert surface.endpoint == "/api/test"
        assert len(surface.parameters) == 1

    def test_exploit_attempt_creation(self):
        """Test ExploitAttempt dataclass."""
        attempt = ExploitAttempt(
            id="attempt-1",
            surface_id="surface-1",
            vulnerability_id="command_injection",
            vulnerability_name="OS Command Injection",
            payload="; id #",
            status=ExploitStatus.CONFIRMED,
            confirmed=True,
            severity_assessment=SeverityAssessment.CRITICAL,
            confidence=0.9,
        )
        
        assert attempt.id == "attempt-1"
        assert attempt.confirmed is True
        assert attempt.severity_assessment == SeverityAssessment.CRITICAL

    def test_confirmed_vulnerability_creation(self):
        """Test ConfirmedVulnerability dataclass."""
        vuln = ConfirmedVulnerability(
            id="vuln-1",
            vulnerability_id="command_injection",
            vulnerability_name="OS Command Injection",
            target_type=TargetType.HTTP_WEB,
            endpoint="/api/exec",
            severity=SeverityAssessment.CRITICAL,
            security_impact="Remote code execution",
            exploitation_steps=["Step 1"],
            payload="; id #",
            evidence=["Evidence"],
            confidence=0.9,
            cwe="CWE-78",
            cvss_estimate=9.8,
        )
        
        assert vuln.id == "vuln-1"
        assert vuln.severity == SeverityAssessment.CRITICAL
        assert vuln.cvss_estimate == 9.8

    def test_runtime_test_report_creation(self):
        """Test RuntimeTestReport dataclass."""
        report = RuntimeTestReport(
            investigation_id="test-123",
            target_path="/tmp/test",
            target_type=TargetType.HTTP_WEB,
        )
        
        assert report.investigation_id == "test-123"
        assert report.target_type == TargetType.HTTP_WEB
        assert len(report.attack_surfaces) == 0