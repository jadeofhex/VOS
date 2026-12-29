"""Investigation management."""

import logging
from datetime import datetime
from typing import Optional

from sqlalchemy.orm import Session

from vos.storage.models import Investigation, Lead, Finding

logger = logging.getLogger(__name__)


class InvestigationManager:
    """Manages investigation lifecycle and queries."""

    def __init__(self, session: Session):
        self.session = session

    def get_investigation(self, investigation_id: str) -> Optional[Investigation]:
        """Get an investigation by ID."""
        return self.session.query(Investigation).filter(
            Investigation.id == investigation_id
        ).first()

    def list_investigations(
        self,
        status: Optional[str] = None,
        limit: int = 100,
    ) -> list[Investigation]:
        """List investigations."""
        query = self.session.query(Investigation)

        if status:
            query = query.filter(Investigation.status == status)

        return query.limit(limit).all()

    def get_investigation_leads(self, investigation_id: str) -> list[Lead]:
        """Get all leads for an investigation."""
        return self.session.query(Lead).filter(
            Lead.investigation_id == investigation_id
        ).all()

    def get_investigation_findings(self, investigation_id: str) -> list[Finding]:
        """Get all findings for an investigation."""
        return self.session.query(Finding).filter(
            Finding.investigation_id == investigation_id
        ).all()

    def get_investigation_summary(self, investigation_id: str) -> dict:
        """Get a summary of an investigation."""
        investigation = self.get_investigation(investigation_id)
        if not investigation:
            raise ValueError(f"Investigation not found: {investigation_id}")

        leads = self.get_investigation_leads(investigation_id)
        findings = self.get_investigation_findings(investigation_id)

        return {
            "id": investigation.id,
            "repository_url": investigation.repository_url,
            "status": investigation.status,
            "total_leads": len(leads),
            "total_findings": len(findings),
            "leads_by_status": self._count_by_status(leads),
            "findings_by_severity": self._count_by_severity(findings),
        }

    def _count_by_status(self, leads: list[Lead]) -> dict[str, int]:
        """Count leads by status."""
        counts: dict[str, int] = {}
        for lead in leads:
            status = lead.status.value
            counts[status] = counts.get(status, 0) + 1
        return counts

    def _count_by_severity(self, findings: list[Finding]) -> dict[str, int]:
        """Count findings by severity."""
        counts: dict[str, int] = {}
        for finding in findings:
            severity = finding.severity.value
            counts[severity] = counts.get(severity, 0) + 1
        return counts