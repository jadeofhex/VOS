"""Lead lifecycle management."""

import logging
from datetime import datetime
from typing import Optional

from sqlalchemy.orm import Session

from vos.storage.models import Lead, LeadStatus, ValidationVerdict

logger = logging.getLogger(__name__)


class LeadManager:
    """Manages lead lifecycle and state transitions."""

    VALID_TRANSITIONS = {
        LeadStatus.DISCOVERED: [
            LeadStatus.QUEUED,
            LeadStatus.INVESTIGATING,
            LeadStatus.REJECTED,
        ],
        LeadStatus.QUEUED: [
            LeadStatus.INVESTIGATING,
            LeadStatus.REJECTED,
        ],
        LeadStatus.INVESTIGATING: [
            LeadStatus.TESTING,
            LeadStatus.CONFIRMED,
            LeadStatus.REJECTED,
            LeadStatus.INCONCLUSIVE,
            LeadStatus.NEEDS_REVIEW,
        ],
        LeadStatus.TESTING: [
            LeadStatus.CONFIRMED,
            LeadStatus.REJECTED,
            LeadStatus.INCONCLUSIVE,
            LeadStatus.NEEDS_REVIEW,
        ],
        LeadStatus.INCONCLUSIVE: [
            LeadStatus.INVESTIGATING,  # Can be re-investigated
            LeadStatus.NEEDS_REVIEW,
        ],
        LeadStatus.NEEDS_REVIEW: [
            LeadStatus.INVESTIGATING,
            LeadStatus.CONFIRMED,
            LeadStatus.REJECTED,
        ],
        LeadStatus.CONFIRMED: [],  # Terminal state
        LeadStatus.REJECTED: [],  # Terminal state
        LeadStatus.ESCALATED: [],  # Terminal state
    }

    def __init__(self, session: Session):
        self.session = session

    def create_lead(
        self,
        investigation_id: str,
        title: str,
        category: str,
        source_file: Optional[str] = None,
        source_function: Optional[str] = None,
        line_start: Optional[int] = None,
        line_end: Optional[int] = None,
        hypothesis: Optional[str] = None,
        confidence: float = 0.0,
        severity_estimate: Optional[str] = None,
    ) -> Lead:
        """Create a new lead."""
        lead = Lead(
            id=self._generate_id("LEAD"),
            investigation_id=investigation_id,
            title=title,
            category=category,
            status=LeadStatus.DISCOVERED,
            confidence=confidence,
            source_file=source_file,
            source_function=source_function,
            line_start=line_start,
            line_end=line_end,
            hypothesis=hypothesis,
            severity_estimate=severity_estimate,
        )

        self.session.add(lead)
        self.session.flush()

        logger.info(f"Created lead {lead.id}: {title}")
        return lead

    def transition_status(
        self,
        lead_id: str,
        new_status: LeadStatus,
        reason: Optional[str] = None,
    ) -> Lead:
        """Transition a lead to a new status."""
        lead = self.session.query(Lead).filter(Lead.id == lead_id).first()
        if not lead:
            raise ValueError(f"Lead not found: {lead_id}")

        current_status = lead.status
        valid_transitions = self.VALID_TRANSITIONS.get(current_status, [])

        if new_status not in valid_transitions:
            raise ValueError(
                f"Invalid transition from {current_status.value} to {new_status.value}. "
                f"Valid transitions: {[s.value for s in valid_transitions]}"
            )

        lead.status = new_status
        lead.updated_at = datetime.utcnow()

        if reason and new_status == LeadStatus.REJECTED:
            lead.rejection_reason = reason

        self.session.flush()

        logger.info(f"Lead {lead_id} transitioned: {current_status.value} -> {new_status.value}")
        return lead

    def update_confidence(self, lead_id: str, new_confidence: float) -> Lead:
        """Update lead confidence score."""
        lead = self.session.query(Lead).filter(Lead.id == lead_id).first()
        if not lead:
            raise ValueError(f"Lead not found: {lead_id}")

        lead.confidence = max(0.0, min(1.0, new_confidence))
        lead.updated_at = datetime.utcnow()
        self.session.flush()

        return lead

    def get_leads_for_investigation(
        self,
        investigation_id: str,
        status: Optional[LeadStatus] = None,
    ) -> list[Lead]:
        """Get all leads for an investigation."""
        query = self.session.query(Lead).filter(
            Lead.investigation_id == investigation_id
        )

        if status:
            query = query.filter(Lead.status == status)

        return query.all()

    def get_leads_by_status(
        self,
        investigation_id: str,
    ) -> dict[LeadStatus, list[Lead]]:
        """Get leads grouped by status."""
        leads = self.get_leads_for_investigation(investigation_id)

        result: dict[LeadStatus, list[Lead]] = {}
        for lead in leads:
            if lead.status not in result:
                result[lead.status] = []
            result[lead.status].append(lead)

        return result

    def can_be_reinvestigated(self, lead_id: str) -> bool:
        """Check if a lead can be re-investigated."""
        lead = self.session.query(Lead).filter(Lead.id == lead_id).first()
        if not lead:
            return False

        return lead.status in [LeadStatus.INCONCLUSIVE, LeadStatus.NEEDS_REVIEW]

    def _generate_id(self, prefix: str) -> str:
        """Generate a unique ID."""
        import uuid
        return f"{prefix}-{uuid.uuid4().hex[:8].upper()}"