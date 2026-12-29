"""SQLAlchemy models for VOS persistence layer."""

import enum
from datetime import datetime
from typing import Optional

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    func,
)
from sqlalchemy.orm import DeclarativeBase, relationship


class Base(DeclarativeBase):
    """Base class for all database models."""
    pass


class LeadStatus(enum.Enum):
    """Lead lifecycle states."""
    DISCOVERED = "discovered"
    QUEUED = "queued"
    INVESTIGATING = "investigating"
    TESTING = "testing"
    INCONCLUSIVE = "inconclusive"
    REJECTED = "rejected"
    ESCALATED = "escalated"
    CONFIRMED = "confirmed"
    NEEDS_REVIEW = "needs_review"


class ValidationVerdict(enum.Enum):
    """Validation outcome."""
    PENDING = "pending"
    SUPPORTED = "supported"
    DISPROVEN = "disproven"
    INCONCLUSIVE = "inconclusive"
    ERROR = "error"


class Severity(enum.Enum):
    """Vulnerability severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class EvidenceType(enum.Enum):
    """Types of evidence."""
    SOURCE_CODE = "source_code"
    SOURCE_LOCATION = "source_location"
    CALL_GRAPH = "call_graph"
    DATA_FLOW_TRACE = "data_flow_trace"
    EXECUTION_TRACE = "execution_trace"
    HTTP_REQUEST = "http_request"
    HTTP_RESPONSE = "http_response"
    TEST_OUTPUT = "test_output"
    STACK_TRACE = "stack_trace"
    RUNTIME_LOG = "runtime_log"
    DATABASE_RESULT = "database_result"
    BROWSER_RESULT = "browser_result"
    REPRODUCTION_SCRIPT = "reproduction_script"
    PATCH_COMPARISON = "patch_comparison"
    CONFIGURATION = "configuration"
    AGENT_ANALYSIS = "agent_analysis"


class Investigation(Base):
    """An investigation of a repository."""
    __tablename__ = "investigations"

    id = Column(String(20), primary_key=True)  # INV-000001
    repository_url = Column(String(500), nullable=False)
    repository_path = Column(String(500))
    commit_sha = Column(String(40))
    branch = Column(String(200))

    status = Column(String(50), default="created")
    started_at = Column(DateTime, default=datetime.utcnow)
    completed_at = Column(DateTime)

    config = Column(JSON, default={})
    notes = Column(Text)

    # Relationships
    leads = relationship("Lead", back_populates="investigation")
    findings = relationship("Finding", back_populates="investigation")

    def __repr__(self) -> str:
        return f"<Investigation {self.id}>"


class Lead(Base):
    """A suspicious code location or behavior requiring investigation."""
    __tablename__ = "leads"

    id = Column(String(20), primary_key=True)  # LEAD-000001
    investigation_id = Column(String(20), ForeignKey("investigations.id"), nullable=False)

    title = Column(String(500), nullable=False)
    category = Column(String(100))  # authorization, injection, etc.
    status = Column(Enum(LeadStatus), default=LeadStatus.DISCOVERED)

    verdict = Column(Enum(ValidationVerdict), default=ValidationVerdict.PENDING)
    confidence = Column(Float, default=0.0)
    severity_estimate = Column(Enum(Severity))

    # Source location information
    source_file = Column(String(500))
    source_function = Column(String(200))
    line_start = Column(Integer)
    line_end = Column(Integer)

    # Hypothesis and analysis
    hypothesis = Column(Text)
    hypothesis_questions = Column(JSON, default=[])

    # Relationships
    investigation = relationship("Investigation", back_populates="leads")
    validation_attempts = relationship("ValidationAttempt", back_populates="lead")
    evidence = relationship("Evidence", back_populates="lead")
    findings = relationship("Finding", back_populates="source_lead")

    # Rejection/limitations
    rejection_reason = Column(Text)
    limitations = Column(JSON, default=[])

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def __repr__(self) -> str:
        return f"<Lead {self.id} ({self.status.value})>"


class Finding(Base):
    """A confirmed vulnerability supported by validation evidence."""
    __tablename__ = "findings"

    id = Column(String(20), primary_key=True)  # FIND-000001
    investigation_id = Column(String(20), ForeignKey("investigations.id"), nullable=False)

    # Link to originating lead
    source_lead_id = Column(String(20), ForeignKey("leads.id"), nullable=True)

    title = Column(String(500), nullable=False)
    vulnerability_category = Column(String(100))
    severity = Column(Enum(Severity), nullable=False)

    # Affected component
    affected_file = Column(String(500))
    affected_function = Column(String(200))
    line_start = Column(Integer)
    line_end = Column(Integer)

    # Validation details
    description = Column(Text)
    root_cause = Column(Text)
    impact = Column(Text)
    remediation = Column(Text)

    # Reproduction
    reproduction_steps = Column(JSON, default=[])
    expected_behavior = Column(Text)
    observed_behavior = Column(Text)

    # Validation status
    validation_status = Column(String(50), default="validated")
    confidence = Column(Float, default=1.0)

    # Relationships
    investigation = relationship("Investigation", back_populates="findings")
    source_lead = relationship("Lead", back_populates="findings")
    evidence = relationship("Evidence", back_populates="finding")

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def __repr__(self) -> str:
        return f"<Finding {self.id} ({self.severity.value})>"


class Evidence(Base):
    """Evidence supporting a lead or finding."""
    __tablename__ = "evidence"

    id = Column(String(20), primary_key=True)  # EVID-000001
    investigation_id = Column(String(20), ForeignKey("investigations.id"), nullable=False)

    # Links (evidence can support either leads or findings)
    lead_id = Column(String(20), ForeignKey("leads.id"), nullable=True)
    finding_id = Column(String(20), ForeignKey("findings.id"), nullable=True)
    validation_attempt_id = Column(String(20), ForeignKey("validation_attempts.id"), nullable=True)

    type = Column(Enum(EvidenceType), nullable=False)
    description = Column(Text)

    # Artifact storage
    artifact_path = Column(String(500))
    content = Column(Text)  # For inline evidence

    # Source location
    source_file = Column(String(500))
    line_start = Column(Integer)
    line_end = Column(Integer)

    # Metadata
    checksum = Column(String(64))
    collected_at = Column(DateTime, default=datetime.utcnow)
    agent_id = Column(String(100))

    verification_status = Column(String(50), default="captured")

    # Relationships
    lead = relationship("Lead", back_populates="evidence")
    finding = relationship("Finding", back_populates="evidence")
    validation_attempt = relationship("ValidationAttempt", backref="evidence_items")

    def __repr__(self) -> str:
        return f"<Evidence {self.id} ({self.type.value})>"


class ValidationAttempt(Base):
    """A record of validation testing against a lead."""
    __tablename__ = "validation_attempts"

    id = Column(String(20), primary_key=True)  # VAL-000001
    lead_id = Column(String(20), ForeignKey("leads.id"), nullable=False)

    # Test details
    test_type = Column(String(100))  # unit, integration, fuzzing, etc.
    test_description = Column(Text)

    # Execution
    started_at = Column(DateTime, default=datetime.utcnow)
    completed_at = Column(DateTime)
    duration_seconds = Column(Float)

    # Results
    verdict = Column(Enum(ValidationVerdict), default=ValidationVerdict.PENDING)
    confidence_delta = Column(Float)  # How much confidence changed

    # Output
    stdout = Column(Text)
    stderr = Column(Text)
    error_message = Column(Text)

    # Test code
    test_code = Column(Text)
    test_file_path = Column(String(500))

    # Relationships
    lead = relationship("Lead", back_populates="validation_attempts")
    test_results = relationship("TestResult", back_populates="validation_attempt")

    def __repr__(self) -> str:
        return f"<ValidationAttempt {self.id} ({self.verdict.value})>"


class TestResult(Base):
    """Individual test result within a validation attempt."""
    __tablename__ = "test_results"

    id = Column(String(20), primary_key=True)  # TRES-000001
    validation_attempt_id = Column(String(20), ForeignKey("validation_attempts.id"), nullable=False)

    test_name = Column(String(500))
    passed = Column(Boolean)
    skipped = Column(Boolean, default=False)

    duration_seconds = Column(Float)
    output = Column(Text)
    error = Column(Text)

    # Relationships
    validation_attempt = relationship("ValidationAttempt", back_populates="test_results")

    def __repr__(self) -> str:
        status = "PASSED" if self.passed else "FAILED" if self.passed is False else "SKIPPED"
        return f"<TestResult {self.id} ({status})>"


# Add validation_attempt_id to Evidence for linking evidence to validation attempts
# This allows evidence to be associated with specific validation runs