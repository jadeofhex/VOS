"""Finding management and lifecycle."""

import logging
from datetime import datetime
from typing import Optional

from sqlalchemy.orm import Session

from vos.storage.models import Finding, Lead, Severity

logger = logging.getLogger(__name__)


class FindingManager:
    """Manages finding creation and lifecycle."""

    def __init__(self, session: Session):
        self.session = session

    def create_finding(
        self,
        investigation_id: str,
        source_lead_id: str,
        title: str,
        vulnerability_category: str,
        severity: Severity,
        affected_file: Optional[str] = None,
        affected_function: Optional[str] = None,
        line_start: Optional[int] = None,
        line_end: Optional[int] = None,
        description: Optional[str] = None,
        root_cause: Optional[str] = None,
        impact: Optional[str] = None,
        remediation: Optional[str] = None,
        reproduction_steps: Optional[list[str]] = None,
        expected_behavior: Optional[str] = None,
        observed_behavior: Optional[str] = None,
        confidence: float = 1.0,
    ) -> Finding:
        """Create a new finding from a confirmed lead."""
        finding = Finding(
            id=self._generate_id("FIND"),
            investigation_id=investigation_id,
            source_lead_id=source_lead_id,
            title=title,
            vulnerability_category=vulnerability_category,
            severity=severity,
            affected_file=affected_file,
            affected_function=affected_function,
            line_start=line_start,
            line_end=line_end,
            description=description,
            root_cause=root_cause,
            impact=impact,
            remediation=remediation,
            reproduction_steps=reproduction_steps or [],
            expected_behavior=expected_behavior,
            observed_behavior=observed_behavior,
            validation_status="validated",
            confidence=confidence,
        )

        self.session.add(finding)
        self.session.flush()

        logger.info(f"Created finding {finding.id}: {title}")
        return finding

    def create_from_lead(self, lead: Lead) -> Finding:
        """Create a finding from a confirmed lead."""
        return self.create_finding(
            investigation_id=lead.investigation_id,
            source_lead_id=lead.id,
            title=lead.title,
            vulnerability_category=lead.category or "unknown",
            severity=lead.severity_estimate or Severity.MEDIUM,
            affected_file=lead.source_file,
            affected_function=lead.source_function,
            line_start=lead.line_start,
            line_end=lead.line_end,
            description=lead.hypothesis,
            confidence=0.9,
        )

    def get_findings_for_investigation(
        self,
        investigation_id: str,
        severity: Optional[Severity] = None,
    ) -> list[Finding]:
        """Get all findings for an investigation."""
        query = self.session.query(Finding).filter(
            Finding.investigation_id == investigation_id
        )

        if severity:
            query = query.filter(Finding.severity == severity)

        return query.all()

    def get_findings_by_severity(
        self,
        investigation_id: str,
    ) -> dict[Severity, list[Finding]]:
        """Get findings grouped by severity."""
        findings = self.get_findings_for_investigation(investigation_id)

        result: dict[Severity, list[Finding]] = {}
        for finding in findings:
            if finding.severity not in result:
                result[finding.severity] = []
            result[finding.severity].append(finding)

        return result

    def update_finding(
        self,
        finding_id: str,
        **updates,
    ) -> Finding:
        """Update a finding."""
        finding = self.session.query(Finding).filter(Finding.id == finding_id).first()
        if not finding:
            raise ValueError(f"Finding not found: {finding_id}")

        for key, value in updates.items():
            if hasattr(finding, key):
                setattr(finding, key, value)

        finding.updated_at = datetime.utcnow()
        self.session.flush()

        return finding

    def get_finding_statistics(self, investigation_id: str) -> dict[str, int]:
        """Get finding statistics for an investigation."""
        findings = self.get_findings_for_investigation(investigation_id)

        stats = {
            "total": len(findings),
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }

        for finding in findings:
            severity_name = finding.severity.value
            if severity_name in stats:
                stats[severity_name] += 1

        return stats

    def _generate_id(self, prefix: str) -> str:
        """Generate a unique ID."""
        import uuid
        return f"{prefix}-{uuid.uuid4().hex[:8].upper()}"