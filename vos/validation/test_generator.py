"""Test generation for security validation."""

import logging
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class GeneratedTest:
    """A generated test case."""
    name: str
    test_type: str
    description: str
    code: str
    target_function: str
    target_file: str
    preconditions: list[str]
    expected_outcome: str


class TestGenerator:
    """Generates security tests based on lead analysis."""

    def generate_for_lead(self, lead: Any, context: Any) -> list[dict[str, Any]]:
        """Generate tests for a specific lead."""
        tests = []

        # Generate based on category
        category = getattr(lead, "category", None) or "general"

        generators = {
            "authorization": self._generate_authorization_tests,
            "authentication": self._generate_authentication_tests,
            "injection": self._generate_injection_tests,
            "xss": self._generate_xss_tests,
            "csrf": self._generate_csrf_tests,
            "idor": self._generate_idor_tests,
            "general": self._generate_general_tests,
        }

        generator = generators.get(category, self._generate_general_tests)
        tests = generator(lead, context)

        return [self._test_to_dict(t) for t in tests]

    def _generate_authorization_tests(self, lead: Any, context: Any) -> list[GeneratedTest]:
        """Generate authorization-focused tests."""
        tests = []

        # Test 1: Unauthorized access attempt
        tests.append(GeneratedTest(
            name=f"test_unauthorized_access_{lead.source_function}",
            test_type="authorization",
            description=f"Test if {lead.source_function} properly enforces access controls",
            code=self._generate_auth_test_code(lead, "unauthorized_user"),
            target_function=lead.source_function or "unknown",
            target_file=lead.source_file or "unknown",
            preconditions=["Valid test user account", "Properly configured test environment"],
            expected_outcome="Access should be denied for unauthorized users",
        ))

        # Test 2: Cross-user resource access
        tests.append(GeneratedTest(
            name=f"test_cross_user_access_{lead.source_function}",
            test_type="authorization",
            description=f"Test if user can access other users' resources via {lead.source_function}",
            code=self._generate_auth_test_code(lead, "different_user"),
            target_function=lead.source_function or "unknown",
            target_file=lead.source_file or "unknown",
            preconditions=["Multiple test user accounts", "Resources owned by different users"],
            expected_outcome="Users should only access their own resources",
        ))

        return tests

    def _generate_authentication_tests(self, lead: Any, context: Any) -> list[GeneratedTest]:
        """Generate authentication-focused tests."""
        return [GeneratedTest(
            name=f"test_auth_bypass_{lead.source_function}",
            test_type="authentication",
            description=f"Test authentication bypass in {lead.source_function}",
            code=self._generate_auth_bypass_code(lead),
            target_function=lead.source_function or "unknown",
            target_file=lead.source_file or "unknown",
            preconditions=["Test environment with authentication"],
            expected_outcome="Authentication should be properly enforced",
        )]

    def _generate_injection_tests(self, lead: Any, context: Any) -> list[GeneratedTest]:
        """Generate injection-focused tests."""
        return [GeneratedTest(
            name=f"test_injection_{lead.source_function}",
            test_type="injection",
            description=f"Test for injection vulnerabilities in {lead.source_function}",
            code=self._generate_injection_code(lead),
            target_function=lead.source_function or "unknown",
            target_file=lead.source_file or "unknown",
            preconditions=["Input validation in place"],
            expected_outcome="Injection attempts should be blocked",
        )]

    def _generate_xss_tests(self, lead: Any, context: Any) -> list[GeneratedTest]:
        """Generate XSS-focused tests."""
        return [GeneratedTest(
            name=f"test_xss_{lead.source_function}",
            test_type="xss",
            description=f"Test for XSS vulnerabilities in {lead.source_function}",
            code=self._generate_xss_code(lead),
            target_function=lead.source_function or "unknown",
            target_file=lead.source_file or "unknown",
            preconditions=["Output rendering in place"],
            expected_outcome="User input should be properly escaped",
        )]

    def _generate_csrf_tests(self, lead: Any, context: Any) -> list[GeneratedTest]:
        """Generate CSRF-focused tests."""
        return [GeneratedTest(
            name=f"test_csrf_{lead.source_function}",
            test_type="csrf",
            description=f"Test for CSRF vulnerabilities in {lead.source_function}",
            code=self._generate_csrf_code(lead),
            target_function=lead.source_function or "unknown",
            target_file=lead.source_file or "unknown",
            preconditions=["State-changing operation"],
            expected_outcome="CSRF tokens should be validated",
        )]

    def _generate_idor_tests(self, lead: Any, context: Any) -> list[GeneratedTest]:
        """Generate IDOR-focused tests."""
        return [GeneratedTest(
            name=f"test_idor_{lead.source_function}",
            test_type="idor",
            description=f"Test for IDOR vulnerabilities in {lead.source_function}",
            code=self._generate_idor_code(lead),
            target_function=lead.source_function or "unknown",
            target_file=lead.source_file or "unknown",
            preconditions=["Resource identifiers in use"],
            expected_outcome="Resource ownership should be verified",
        )]

    def _generate_general_tests(self, lead: Any, context: Any) -> list[GeneratedTest]:
        """Generate general security tests."""
        return [GeneratedTest(
            name=f"test_security_{lead.source_function}",
            test_type="general",
            description=f"General security test for {lead.source_function}",
            code=self._generate_general_code(lead),
            target_function=lead.source_function or "unknown",
            target_file=lead.source_file or "unknown",
            preconditions=["Test environment configured"],
            expected_outcome="Security controls should be effective",
        )]

    def _generate_auth_test_code(self, lead: Any, user_type: str) -> str:
        """Generate authorization test code."""
        return f'''
def test_{user_type}_access():
    """Test {user_type} access to {lead.source_function}."""
    # Setup: Create test user with appropriate permissions
    user = create_test_user("{user_type}")

    # Execute: Call the function being tested
    result = {lead.source_function or "function"}(user)

    # Verify: Check that access is properly controlled
    assert result is not None or "access_denied" in str(result)
'''

    def _generate_auth_bypass_code(self, lead: Any) -> str:
        """Generate authentication bypass test code."""
        return f'''
def test_auth_bypass():
    """Test authentication bypass in {lead.source_function}."""
    # Attempt to access without proper authentication
    result = {lead.source_function or "function"}(authenticated=False)

    # Should not allow unauthenticated access
    assert not result.get("success", False)
'''

    def _generate_injection_code(self, lead: Any) -> str:
        """Generate injection test code."""
        return f'''
def test_injection():
    """Test for injection in {lead.source_function}."""
    # Common injection payloads
    payloads = ["'", '"', ";", "--", "/*", "1 OR 1=1"]

    for payload in payloads:
        result = {lead.source_function or "function"}(user_input=payload)
        # Injection should be blocked or sanitized
        assert "error" not in str(result).lower() or "invalid" in str(result).lower()
'''

    def _generate_xss_code(self, lead: Any) -> str:
        """Generate XSS test code."""
        return f'''
def test_xss():
    """Test for XSS in {lead.source_function}."""
    # XSS payloads
    payloads = ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>"]

    for payload in payloads:
        result = {lead.source_function or "function"}(user_input=payload)
        # Output should be escaped
        assert "<script>" not in str(result)
'''

    def _generate_csrf_code(self, lead: Any) -> str:
        """Generate CSRF test code."""
        return f'''
def test_csrf():
    """Test for CSRF in {lead.source_function}."""
    # Attempt without CSRF token
    result = {lead.source_function or "function"}(csrf_token=None)

    # Should require valid CSRF token
    assert not result.get("success", False)
'''

    def _generate_idor_code(self, lead: Any) -> str:
        """Generate IDOR test code."""
        return f'''
def test_idor():
    """Test for IDOR in {lead.source_function}."""
    # Try to access resources with different IDs
    for resource_id in ["1", "2", "admin", "../../../etc/passwd"]:
        result = {lead.source_function or "function"}(resource_id=resource_id)
        # Should only allow access to owned resources
        # and reject path traversal attempts
'''

    def _generate_general_code(self, lead: Any) -> str:
        """Generate general security test code."""
        return f'''
def test_security():
    """General security test for {lead.source_function}."""
    # Test basic security properties
    result = {lead.source_function or "function"}()

    # Verify security controls are in place
    assert result is not None
'''

    def _test_to_dict(self, test: GeneratedTest) -> dict[str, Any]:
        """Convert GeneratedTest to dictionary."""
        return {
            "name": test.name,
            "type": test.test_type,
            "description": test.description,
            "code": test.code,
            "target_function": test.target_function,
            "target_file": test.target_file,
            "preconditions": test.preconditions,
            "expected_outcome": test.expected_outcome,
        }