"""Main validation engine for VOS."""

import logging
from datetime import datetime
from pathlib import Path
from typing import Optional

from sqlalchemy.orm import Session

from vos.storage.models import (
    Finding,
    Lead,
    LeadStatus,
    ValidationVerdict,
)
from vos.validation.pipeline import ValidationPipeline, PipelineContext

logger = logging.getLogger(__name__)


class ValidationEngine:
    """Main validation engine orchestrating lead investigation."""

    def __init__(self, session: Session, workspace_path: Path):
        self.session = session
        self.workspace_path = workspace_path
        self.pipeline = ValidationPipeline(session, workspace_path)

    def validate_lead(self, lead_id: str) -> PipelineContext:
        """Validate a single lead through the complete pipeline."""
        lead = self.session.query(Lead).filter(Lead.id == lead_id).first()
        if not lead:
            raise ValueError(f"Lead not found: {lead_id}")

        # Update lead status to investigating
        lead.status = LeadStatus.INVESTIGATING
        lead.updated_at = datetime.utcnow()
        self.session.flush()

        logger.info(f"Starting validation for lead {lead_id}")

        # Execute pipeline
        context = self.pipeline.execute(lead)

        logger.info(
            f"Completed validation for lead {lead_id}: {context.verdict.value}"
        )

        return context

    def validate_batch(self, lead_ids: list[str]) -> dict[str, PipelineContext]:
        """Validate multiple leads."""
        results = {}
        for lead_id in lead_ids:
            try:
                results[lead_id] = self.validate_lead(lead_id)
            except Exception as e:
                logger.error(f"Failed to validate lead {lead_id}: {e}")
                results[lead_id] = None
        return results

    def get_findings_for_lead(self, lead_id: str) -> list[Finding]:
        """Get all findings linked to a lead."""
        return self.session.query(Finding).filter(
            Finding.source_lead_id == lead_id
        ).all()

    def get_lead_status_summary(self, investigation_id: str) -> dict[str, int]:
        """Get summary of lead statuses for an investigation."""
        from sqlalchemy import func

        results = self.session.query(
            Lead.status, func.count(Lead.id)
        ).filter(
            Lead.investigation_id == investigation_id
        ).group_by(Lead.status).all()

        return {status.value: count for status, count in results}