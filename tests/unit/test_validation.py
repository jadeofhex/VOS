"""Tests for the validation engine."""

import pytest
from datetime import datetime
from pathlib import Path
from unittest.mock import MagicMock

from vos.storage.models import (
    Lead,
    LeadStatus,
    Finding,
    ValidationVerdict,
    Severity,
)
from vos.validation.pipeline import ValidationPipeline, PipelineContext
from vos.validation.engine import ValidationEngine
from vos.validation.test_generator import TestGenerator


class TestPipelineContext:
    """Tests for PipelineContext."""

    def test_context_initialization(self):
        """Test context initialization with required fields."""
        lead = MagicMock(spec=Lead)
        lead.id = "LEAD-001"
        lead.investigation_id = "INV-001"

        context = PipelineContext(
            lead=lead,
            investigation_id="INV-001",
            workspace_path=Path("/tmp/test"),
        )

        assert context.lead is lead
        assert context.investigation_id == "INV-001"
        assert context.verdict == ValidationVerdict.PENDING
        assert context.errors == []
        assert context.stage_history == []


class TestValidationPipeline:
    """Tests for ValidationPipeline."""

    def test_pipeline_initialization(self):
        """Test pipeline initialization."""
        session = MagicMock()
        workspace = Path("/tmp/workspace")

        pipeline = ValidationPipeline(session, workspace)

        assert pipeline.session is session
        assert pipeline.workspace_path is workspace

    def test_generate_hypothesis(self):
        """Test hypothesis generation."""
        session = MagicMock()
        workspace = Path("/tmp/workspace")
        pipeline = ValidationPipeline(session, workspace)

        lead = MagicMock(spec=Lead)
        lead.source_file = "app/routes.py"
        lead.source_function = "get_user"
        lead.category = "authorization"

        context = PipelineContext(
            lead=lead,
            investigation_id="INV-001",
            workspace_path=workspace,
        )

        hypothesis = pipeline._generate_hypothesis(context)

        assert "authorization" in hypothesis.lower() or "access" in hypothesis.lower()


class TestTestGenerator:
    """Tests for TestGenerator."""

    def test_generator_initialization(self):
        """Test generator initialization."""
        generator = TestGenerator()
        assert generator is not None

    def test_generate_authorization_tests(self):
        """Test authorization test generation."""
        generator = TestGenerator()

        lead = MagicMock(spec=Lead)
        lead.source_function = "get_invoice"
        lead.source_file = "app/routes/invoices.py"
        lead.category = "authorization"

        context = MagicMock()

        tests = generator.generate_for_lead(lead, context)

        assert len(tests) > 0
        assert any("authorization" in t["type"] for t in tests)

    def test_generate_injection_tests(self):
        """Test injection test generation."""
        generator = TestGenerator()

        lead = MagicMock(spec=Lead)
        lead.source_function = "execute_query"
        lead.source_file = "app/db.py"
        lead.category = "injection"

        context = MagicMock()

        tests = generator.generate_for_lead(lead, context)

        assert len(tests) > 0
        assert any("injection" in t["type"] for t in tests)


class TestValidationEngine:
    """Tests for ValidationEngine."""

    def test_engine_initialization(self):
        """Test engine initialization."""
        session = MagicMock()
        workspace = Path("/tmp/workspace")

        engine = ValidationEngine(session, workspace)

        assert engine.session is session
        assert engine.workspace_path is workspace

    def test_get_lead_status_summary(self):
        """Test lead status summary generation."""
        session = MagicMock()
        workspace = Path("/tmp/workspace")
        engine = ValidationEngine(session, workspace)

        # Mock the query results
        mock_query = MagicMock()
        session.query.return_value = mock_query
        mock_query.filter.return_value = mock_query
        mock_query.group_by.return_value.all.return_value = [
            (LeadStatus.DISCOVERED, 5),
            (LeadStatus.INVESTIGATING, 3),
            (LeadStatus.CONFIRMED, 2),
        ]

        summary = engine.get_lead_status_summary("INV-001")

        assert summary["discovered"] == 5
        assert summary["investigating"] == 3
        assert summary["confirmed"] == 2