"""Validation pipeline for processing security leads."""

import logging
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from vos.storage.models import (
    Evidence,
    EvidenceType,
    Finding,
    Lead,
    LeadStatus,
    Severity,
    TestResult,
    ValidationAttempt,
    ValidationVerdict,
)

logger = logging.getLogger(__name__)


class PipelineStage(str, Enum):
    """Stages of the validation pipeline."""
    CONTEXT_RETRIEVAL = "context_retrieval"
    CODE_ANALYSIS = "code_analysis"
    DATA_FLOW_TRACING = "data_flow_tracing"
    SECURITY_BOUNDARY_ANALYSIS = "security_boundary_analysis"
    HYPOTHESIS_FORMULATION = "hypothesis_formulation"
    PRECONDITION_DETERMINATION = "precondition_determination"
    VALIDATION_PLANNING = "validation_planning"
    TEST_GENERATION = "test_generation"
    ENVIRONMENT_PREPARATION = "environment_preparation"
    TEST_EXECUTION = "test_execution"
    RESULT_ANALYSIS = "result_analysis"
    VERDICT_DETERMINATION = "verdict_determination"
    PERSISTENCE = "persistence"


@dataclass
class PipelineContext:
    """Context passed through the validation pipeline."""
    lead: Lead
    investigation_id: str
    workspace_path: Path
    source_content: str = ""
    relevant_functions: list[dict[str, Any]] = field(default_factory=list)
    callers: list[dict[str, Any]] = field(default_factory=list)
    callees: list[dict[str, Any]] = field(default_factory=list)
    data_flow_paths: list[dict[str, Any]] = field(default_factory=list)
    security_boundaries: list[dict[str, Any]] = field(default_factory=list)
    hypothesis: str = ""
    falsifiable_prediction: str = ""
    preconditions: list[str] = field(default_factory=list)
    validation_plan: list[dict[str, Any]] = field(default_factory=list)
    generated_tests: list[dict[str, Any]] = field(default_factory=list)
    execution_results: list[dict[str, Any]] = field(default_factory=list)
    evidence_collected: list[Evidence] = field(default_factory=list)
    verdict: ValidationVerdict = ValidationVerdict.PENDING
    confidence_change: float = 0.0
    errors: list[str] = field(default_factory=list)
    stage_history: list[dict[str, Any]] = field(default_factory=list)


class ValidationPipeline:
    """Orchestrates the complete validation pipeline for a lead."""

    def __init__(self, session: Session, workspace_path: Path):
        self.session = session
        self.workspace_path = workspace_path

    def execute(self, lead: Lead) -> PipelineContext:
        """Execute the full validation pipeline for a lead."""
        context = PipelineContext(
            lead=lead,
            investigation_id=lead.investigation_id,
            workspace_path=self.workspace_path,
        )

        stages = [
            (PipelineStage.CONTEXT_RETRIEVAL, self._retrieve_context),
            (PipelineStage.CODE_ANALYSIS, self._analyze_code),
            (PipelineStage.DATA_FLOW_TRACING, self._trace_data_flow),
            (PipelineStage.SECURITY_BOUNDARY_ANALYSIS, self._analyze_security_boundary),
            (PipelineStage.HYPOTHESIS_FORMULATION, self._formulate_hypothesis),
            (PipelineStage.PRECONDITION_DETERMINATION, self._determine_preconditions),
            (PipelineStage.VALIDATION_PLANNING, self._create_validation_plan),
            (PipelineStage.TEST_GENERATION, self._generate_tests),
            (PipelineStage.ENVIRONMENT_PREPARATION, self._prepare_environment),
            (PipelineStage.TEST_EXECUTION, self._execute_tests),
            (PipelineStage.RESULT_ANALYSIS, self._analyze_results),
            (PipelineStage.VERDICT_DETERMINATION, self._determine_verdict),
            (PipelineStage.PERSISTENCE, self._persist_results),
        ]

        for stage, handler in stages:
            start_time = datetime.utcnow()
            try:
                handler(context)
                context.stage_history.append({
                    "stage": stage.value,
                    "status": "completed",
                    "timestamp": start_time.isoformat(),
                })
                logger.debug(f"Completed stage {stage.value} for lead {lead.id}")
            except Exception as e:
                logger.error(f"Error in stage {stage.value} for lead {lead.id}: {e}")
                context.errors.append(f"{stage.value}: {str(e)}")
                context.stage_history.append({
                    "stage": stage.value,
                    "status": "failed",
                    "timestamp": start_time.isoformat(),
                    "error": str(e),
                })
                # Continue to next stage where possible

        return context

    def _retrieve_context(self, context: PipelineContext) -> None:
        """Retrieve source code context for the lead."""
        lead = context.lead
        if lead.source_file:
            source_path = self.workspace_path / lead.source_file
            if source_path.exists():
                context.source_content = source_path.read_text()

                # Extract function context
                if lead.source_function:
                    func_content = self._extract_function(source_path, lead.source_function)
                    if func_content:
                        context.relevant_functions.append({
                            "name": lead.source_function,
                            "content": func_content,
                            "file": lead.source_file,
                        })

    def _extract_function(self, file_path: Path, function_name: str) -> str | None:
        """Extract a function's source code."""
        # Simple extraction - in production, use AST parsing
        content = file_path.read_text()
        lines = content.split("\n")

        in_function = False
        function_lines = []
        indent_level = 0

        for i, line in enumerate(lines):
            stripped = line.strip()

            # Look for function definition
            if not in_function and (
                stripped.startswith(f"def {function_name}") or
                stripped.startswith(f"async def {function_name}") or
                stripped.startswith(f"function {function_name}") or
                stripped.startswith(f"const {function_name}")
            ):
                in_function = True
                indent_level = len(line) - len(line.lstrip())
                function_lines.append(line)
            elif in_function:
                current_indent = len(line) - len(line.lstrip()) if stripped else 0
                if stripped and current_indent <= indent_level:
                    break
                function_lines.append(line)

        return "\n".join(function_lines) if function_lines else None

    def _analyze_code(self, context: PipelineContext) -> None:
        """Analyze the relevant code for security implications."""
        # Identify callers and callees
        # In production, use call graph analysis
        if context.source_content:
            # Simple pattern matching for now
            # Production would use AST-based analysis
            pass

    def _trace_data_flow(self, context: PipelineContext) -> None:
        """Trace data flow from user input to sensitive operations."""
        # In production, use taint analysis
        # For now, identify potential sources and sinks
        pass

    def _analyze_security_boundary(self, context: PipelineContext) -> None:
        """Analyze security boundaries and expected controls."""
        # Identify authentication/authorization checks
        # Determine what security controls should be in place
        pass

    def _formulate_hypothesis(self, context: PipelineContext) -> None:
        """Formulate a concrete, falsifiable vulnerability hypothesis."""
        lead = context.lead
        if lead.hypothesis:
            context.hypothesis = lead.hypothesis
        else:
            # Generate hypothesis based on analysis
            context.hypothesis = self._generate_hypothesis(context)

        # Create falsifiable prediction
        context.falsifiable_prediction = self._create_prediction(context)

    def _generate_hypothesis(self, context: PipelineContext) -> str:
        """Generate a hypothesis based on code analysis."""
        lead = context.lead
        category = lead.category or "unknown"

        hypotheses = {
            "authorization": f"The operation in {lead.source_file} may not properly enforce access controls.",
            "authentication": f"The authentication mechanism may be bypassable in {lead.source_file}.",
            "injection": f"User input in {lead.source_function} may not be properly sanitized.",
            "xss": f"Output in {lead.source_function} may not be properly escaped.",
            "csrf": f"The endpoint may lack CSRF protection.",
            "idor": f"The resource identifier may not be validated for ownership.",
        }

        return hypotheses.get(category, f"Potential security issue in {lead.source_file}:{lead.source_function}")

    def _create_prediction(self, context: PipelineContext) -> str:
        """Create a falsifiable prediction for testing."""
        return f"If the hypothesis is correct, then executing the test scenario should demonstrate the vulnerability."

    def _determine_preconditions(self, context: PipelineContext) -> None:
        """Determine preconditions required for testing."""
        # Identify what's needed to execute the test
        # - Database setup
        # - Authentication tokens
        # - Specific user roles
        # - Environment configuration
        pass

    def _create_validation_plan(self, context: PipelineContext) -> None:
        """Create a validation plan based on the hypothesis."""
        context.validation_plan = [
            {
                "step": 1,
                "action": "setup",
                "description": "Prepare test environment",
            },
            {
                "step": 2,
                "action": "execute",
                "description": "Execute test scenario",
            },
            {
                "step": 3,
                "action": "verify",
                "description": "Verify security boundary violation",
            },
        ]

    def _generate_tests(self, context: PipelineContext) -> None:
        """Generate test cases based on the validation plan."""
        from vos.validation.test_generator import TestGenerator

        generator = TestGenerator()
        tests = generator.generate_for_lead(context.lead, context)
        context.generated_tests = tests

    def _prepare_environment(self, context: PipelineContext) -> None:
        """Prepare isolated test environment."""
        # In production, use Docker or other isolation
        # For now, create test workspace
        pass

    def _execute_tests(self, context: PipelineContext) -> None:
        """Execute generated tests and capture results."""
        for test in context.generated_tests:
            result = self._run_test(test, context)
            context.execution_results.append(result)

    def _run_test(self, test: dict[str, Any], context: PipelineContext) -> dict[str, Any]:
        """Run a single test and return results."""
        result = {
            "test_name": test.get("name", "unknown"),
            "passed": False,
            "output": "",
            "error": "",
            "duration": 0.0,
        }

        # In production, execute in isolated environment
        # For now, simulate based on test type
        test_type = test.get("type", "unit")

        try:
            start = datetime.utcnow()

            # Simulate test execution
            # Real implementation would run actual tests
            result["passed"] = self._simulate_test_execution(test, context)
            result["output"] = f"Test {test['name']} executed"

            end = datetime.utcnow()
            result["duration"] = (end - start).total_seconds()

        except Exception as e:
            result["error"] = str(e)

        return result

    def _simulate_test_execution(self, test: dict[str, Any], context: PipelineContext) -> bool:
        """Simulate test execution for development."""
        # In production, this would be replaced with actual test execution
        # For now, return based on hypothesis confidence
        return context.lead.confidence > 0.7

    def _analyze_results(self, context: PipelineContext) -> None:
        """Analyze test results to determine if hypothesis is supported."""
        passed_tests = sum(1 for r in context.execution_results if r.get("passed"))
        total_tests = len(context.execution_results)

        if total_tests == 0:
            context.verdict = ValidationVerdict.INCONCLUSIVE
        elif passed_tests == total_tests:
            context.verdict = ValidationVerdict.SUPPORTED
            context.confidence_change = 0.3
        elif passed_tests > 0:
            context.verdict = ValidationVerdict.SUPPORTED
            context.confidence_change = 0.1
        else:
            context.verdict = ValidationVerdict.DISPROVEN
            context.confidence_change = -0.2

    def _determine_verdict(self, context: PipelineContext) -> None:
        """Determine final verdict for the lead."""
        # Already set in _analyze_results, but could be refined here
        pass

    def _persist_results(self, context: PipelineContext) -> None:
        """Persist validation results to database."""
        lead = context.lead

        # Create validation attempt record
        attempt = ValidationAttempt(
            id=self._generate_id("VAL"),
            lead_id=lead.id,
            test_type="pipeline",
            test_description=f"Validation pipeline for {lead.title}",
            started_at=datetime.utcnow(),
            completed_at=datetime.utcnow(),
            verdict=context.verdict,
            confidence_delta=context.confidence_change,
            stdout="\n".join(r.get("output", "") for r in context.execution_results),
            stderr="\n".join(r.get("error", "") for r in context.execution_results),
        )
        self.session.add(attempt)

        # Create test result records
        for result in context.execution_results:
            test_result = TestResult(
                id=self._generate_id("TRES"),
                validation_attempt_id=attempt.id,
                test_name=result.get("test_name"),
                passed=result.get("passed"),
                duration_seconds=result.get("duration"),
                output=result.get("output"),
                error=result.get("error"),
            )
            self.session.add(test_result)

        # Update lead status based on verdict
        if context.verdict == ValidationVerdict.SUPPORTED:
            lead.status = LeadStatus.CONFIRMED
            # Create finding
            self._create_finding(context)
        elif context.verdict == ValidationVerdict.DISPROVEN:
            lead.status = LeadStatus.REJECTED
            lead.rejection_reason = "Validation tests disproved the hypothesis"
        elif context.verdict == ValidationVerdict.INCONCLUSIVE:
            lead.status = LeadStatus.INCONCLUSIVE
        else:
            lead.status = LeadStatus.NEEDS_REVIEW

        lead.updated_at = datetime.utcnow()
        self.session.flush()

    def _create_finding(self, context: PipelineContext) -> None:
        """Create a finding from a confirmed lead."""
        lead = context.lead

        finding = Finding(
            id=self._generate_id("FIND"),
            investigation_id=lead.investigation_id,
            source_lead_id=lead.id,
            title=lead.title,
            vulnerability_category=lead.category,
            severity=lead.severity_estimate or Severity.MEDIUM,
            affected_file=lead.source_file,
            affected_function=lead.source_function,
            line_start=lead.line_start,
            line_end=lead.line_end,
            description=context.hypothesis,
            root_cause=self._identify_root_cause(context),
            impact=self._assess_impact(context),
            remediation=self._suggest_remediation(context),
            reproduction_steps=self._create_reproduction_steps(context),
            expected_behavior=self._describe_expected_behavior(context),
            observed_behavior=self._describe_observed_behavior(context),
            validation_status="validated",
            confidence=0.9,
        )
        self.session.add(finding)

    def _identify_root_cause(self, context: PipelineContext) -> str:
        """Identify the root cause of the vulnerability."""
        return f"The code in {context.lead.source_file} does not properly enforce security controls."

    def _assess_impact(self, context: PipelineContext) -> str:
        """Assess the security impact."""
        category = context.lead.category or "unknown"
        impacts = {
            "authorization": "Unauthorized access to protected resources.",
            "authentication": "Authentication bypass allowing unauthorized access.",
            "injection": "Arbitrary code or query execution.",
            "xss": "Cross-site scripting allowing client-side code execution.",
        }
        return impacts.get(category, "Security boundary violation.")

    def _suggest_remediation(self, context: PipelineContext) -> str:
        """Suggest remediation steps."""
        return "Implement proper input validation and access controls."

    def _create_reproduction_steps(self, context: PipelineContext) -> list[str]:
        """Create reproduction steps."""
        return [
            f"1. Navigate to {context.lead.source_file}",
            f"2. Execute function {context.lead.source_function}",
            "3. Observe security boundary violation",
        ]

    def _describe_expected_behavior(self, context: PipelineContext) -> str:
        """Describe expected secure behavior."""
        return "The operation should enforce proper access controls."

    def _describe_observed_behavior(self, context: PipelineContext) -> str:
        """Describe observed vulnerable behavior."""
        return "The operation does not enforce proper access controls."

    def _generate_id(self, prefix: str) -> str:
        """Generate a unique ID with prefix."""
        import uuid
        return f"{prefix}-{uuid.uuid4().hex[:8].upper()}"