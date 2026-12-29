"""Central orchestrator for VOS investigations."""

import logging
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from sqlalchemy.orm import Session

from vos.storage.models import Investigation, Lead, LeadStatus
from vos.findings.lead_manager import LeadManager
from vos.validation.engine import ValidationEngine

logger = logging.getLogger(__name__)


class Orchestrator:
    """Central orchestrator managing investigation lifecycle."""

    def __init__(self, session: Session, workspace_path: Path):
        self.session = session
        self.workspace_path = workspace_path
        self.lead_manager = LeadManager(session)
        self.validation_engine = ValidationEngine(session, workspace_path)

    def create_investigation(
        self,
        repository_url: str,
        repository_path: Optional[str] = None,
        branch: Optional[str] = None,
        commit_sha: Optional[str] = None,
        config: Optional[dict[str, Any]] = None,
    ) -> Investigation:
        """Create a new investigation."""
        import uuid

        investigation = Investigation(
            id=f"INV-{uuid.uuid4().hex[:8].upper()}",
            repository_url=repository_url,
            repository_path=repository_path,
            branch=branch,
            commit_sha=commit_sha,
            status="created",
            config=config or {},
        )

        self.session.add(investigation)
        self.session.flush()

        logger.info(f"Created investigation {investigation.id}")
        return investigation

    def start_investigation(self, investigation_id: str) -> Investigation:
        """Start an investigation."""
        investigation = self.session.query(Investigation).filter(
            Investigation.id == investigation_id
        ).first()

        if not investigation:
            raise ValueError(f"Investigation not found: {investigation_id}")

        investigation.status = "running"
        investigation.started_at = datetime.utcnow()
        self.session.flush()

        logger.info(f"Started investigation {investigation_id}")
        return investigation

    def complete_investigation(self, investigation_id: str) -> Investigation:
        """Complete an investigation."""
        investigation = self.session.query(Investigation).filter(
            Investigation.id == investigation_id
        ).first()

        if not investigation:
            raise ValueError(f"Investigation not found: {investigation_id}")

        investigation.status = "completed"
        investigation.completed_at = datetime.utcnow()
        self.session.flush()

        logger.info(f"Completed investigation {investigation_id}")
        return investigation

    def create_lead(
        self,
        investigation_id: str,
        title: str,
        category: str,
        **kwargs,
    ) -> Lead:
        """Create a new lead in an investigation."""
        return self.lead_manager.create_lead(
            investigation_id=investigation_id,
            title=title,
            category=category,
            **kwargs,
        )

    def validate_lead(self, lead_id: str):
        """Validate a lead through the complete pipeline."""
        return self.validation_engine.validate_lead(lead_id)

    def get_investigation_status(self, investigation_id: str) -> dict[str, Any]:
        """Get comprehensive status for an investigation."""
        investigation = self.session.query(Investigation).filter(
            Investigation.id == investigation_id
        ).first()

        if not investigation:
            raise ValueError(f"Investigation not found: {investigation_id}")

        # Get lead statistics
        lead_summary = self.validation_engine.get_lead_status_summary(investigation_id)

        return {
            "investigation": {
                "id": investigation.id,
                "status": investigation.status,
                "repository_url": investigation.repository_url,
                "started_at": investigation.started_at.isoformat() if investigation.started_at else None,
                "completed_at": investigation.completed_at.isoformat() if investigation.completed_at else None,
            },
            "leads": lead_summary,
        }