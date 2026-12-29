"""Tests for database models."""

import pytest
from datetime import datetime
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from vos.storage.models import (
    Base,
    Investigation,
    Lead,
    LeadStatus,
    Finding,
    Evidence,
    EvidenceType,
    ValidationAttempt,
    TestResult,
    ValidationVerdict,
    Severity,
)


@pytest.fixture
def db_session():
    """Create an in-memory database session for testing."""
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    session = Session()
    yield session
    session.close()


class TestInvestigation:
    """Tests for Investigation model."""

    def test_create_investigation(self, db_session):
        """Test creating an investigation."""
        inv = Investigation(
            id="INV-000001",
            repository_url="https://github.com/example/repo",
            status="created",
        )
        db_session.add(inv)
        db_session.commit()

        retrieved = db_session.query(Investigation).filter_by(id="INV-000001").first()
        assert retrieved is not None
        assert retrieved.repository_url == "https://github.com/example/repo"


class TestLead:
    """Tests for Lead model."""

    def test_create_lead(self, db_session):
        """Test creating a lead."""
        # Create investigation first
        inv = Investigation(id="INV-000001", repository_url="https://example.com")
        db_session.add(inv)

        lead = Lead(
            id="LEAD-000001",
            investigation_id="INV-000001",
            title="Potential authorization bypass",
            category="authorization",
            status=LeadStatus.DISCOVERED,
            confidence=0.7,
            source_file="app/routes.py",
            source_function="get_user",
        )
        db_session.add(lead)
        db_session.commit()

        retrieved = db_session.query(Lead).filter_by(id="LEAD-000001").first()
        assert retrieved is not None
        assert retrieved.status == LeadStatus.DISCOVERED
        assert retrieved.confidence == 0.7

    def test_lead_status_transitions(self, db_session):
        """Test lead status enum values."""
        assert LeadStatus.DISCOVERED.value == "discovered"
        assert LeadStatus.INVESTIGATING.value == "investigating"
        assert LeadStatus.CONFIRMED.value == "confirmed"
        assert LeadStatus.REJECTED.value == "rejected"
        assert LeadStatus.INCONCLUSIVE.value == "inconclusive"


class TestFinding:
    """Tests for Finding model."""

    def test_create_finding(self, db_session):
        """Test creating a finding."""
        inv = Investigation(id="INV-000001", repository_url="https://example.com")
        db_session.add(inv)

        lead = Lead(
            id="LEAD-000001",
            investigation_id="INV-000001",
            title="Authorization bypass",
            category="authorization",
        )
        db_session.add(lead)

        finding = Finding(
            id="FIND-000001",
            investigation_id="INV-000001",
            source_lead_id="LEAD-000001",
            title="Authorization Bypass in User Endpoint",
            vulnerability_category="authorization",
            severity=Severity.HIGH,
            affected_file="app/routes.py",
            description="Users can access other users' data",
        )
        db_session.add(finding)
        db_session.commit()

        retrieved = db_session.query(Finding).filter_by(id="FIND-000001").first()
        assert retrieved is not None
        assert retrieved.severity == Severity.HIGH
        assert retrieved.source_lead_id == "LEAD-000001"


class TestEvidence:
    """Tests for Evidence model."""

    def test_create_evidence(self, db_session):
        """Test creating evidence."""
        inv = Investigation(id="INV-000001", repository_url="https://example.com")
        db_session.add(inv)

        lead = Lead(
            id="LEAD-000001",
            investigation_id="INV-000001",
            title="Test lead",
        )
        db_session.add(lead)

        evidence = Evidence(
            id="EVID-000001",
            investigation_id="INV-000001",
            lead_id="LEAD-000001",
            type=EvidenceType.SOURCE_CODE,
            description="Source code snippet",
            content="def get_user(): pass",
            source_file="app/routes.py",
            line_start=10,
            line_end=20,
        )
        db_session.add(evidence)
        db_session.commit()

        retrieved = db_session.query(Evidence).filter_by(id="EVID-000001").first()
        assert retrieved is not None
        assert retrieved.type == EvidenceType.SOURCE_CODE


class TestValidationAttempt:
    """Tests for ValidationAttempt model."""

    def test_create_validation_attempt(self, db_session):
        """Test creating a validation attempt."""
        inv = Investigation(id="INV-000001", repository_url="https://example.com")
        db_session.add(inv)

        lead = Lead(
            id="LEAD-000001",
            investigation_id="INV-000001",
            title="Test lead",
        )
        db_session.add(lead)

        attempt = ValidationAttempt(
            id="VAL-000001",
            lead_id="LEAD-000001",
            test_type="unit",
            test_description="Test authorization",
            verdict=ValidationVerdict.SUPPORTED,
            confidence_delta=0.3,
        )
        db_session.add(attempt)
        db_session.commit()

        retrieved = db_session.query(ValidationAttempt).filter_by(id="VAL-000001").first()
        assert retrieved is not None
        assert retrieved.verdict == ValidationVerdict.SUPPORTED


class TestTestResult:
    """Tests for TestResult model."""

    def test_create_test_result(self, db_session):
        """Test creating a test result."""
        inv = Investigation(id="INV-000001", repository_url="https://example.com")
        db_session.add(inv)

        lead = Lead(
            id="LEAD-000001",
            investigation_id="INV-000001",
            title="Test lead",
        )
        db_session.add(lead)

        attempt = ValidationAttempt(
            id="VAL-000001",
            lead_id="LEAD-000001",
            test_type="unit",
        )
        db_session.add(attempt)

        result = TestResult(
            id="TRES-000001",
            validation_attempt_id="VAL-000001",
            test_name="test_auth_bypass",
            passed=True,
            duration_seconds=1.5,
        )
        db_session.add(result)
        db_session.commit()

        retrieved = db_session.query(TestResult).filter_by(id="TRES-000001").first()
        assert retrieved is not None
        assert retrieved.passed is True