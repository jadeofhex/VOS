"""Evidence collection for validation results."""

import hashlib
import logging
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from vos.storage.models import Evidence, EvidenceType

logger = logging.getLogger(__name__)


class EvidenceCollector:
    """Collects and preserves evidence from validation activities."""

    def __init__(self, session: Session, artifacts_dir: Path):
        self.session = session
        self.artifacts_dir = artifacts_dir
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)

    def collect_source_evidence(
        self,
        investigation_id: str,
        lead_id: str,
        source_file: str,
        line_start: int,
        line_end: int,
        description: str = "",
    ) -> Evidence:
        """Collect source code as evidence."""
        content = self._read_source_segment(source_file, line_start, line_end)

        evidence = Evidence(
            id=self._generate_id("EVID"),
            investigation_id=investigation_id,
            lead_id=lead_id,
            type=EvidenceType.SOURCE_CODE,
            description=description or f"Source code from {source_file}",
            content=content,
            source_file=source_file,
            line_start=line_start,
            line_end=line_end,
            checksum=self._calculate_checksum(content),
            collected_at=datetime.utcnow(),
            verification_status="captured",
        )

        self.session.add(evidence)
        self.session.flush()

        return evidence

    def collect_test_output(
        self,
        investigation_id: str,
        lead_id: str,
        test_name: str,
        output: str,
        error: str = "",
    ) -> Evidence:
        """Collect test execution output as evidence."""
        content = f"Test: {test_name}\n\nOutput:\n{output}\n"
        if error:
            content += f"\nError:\n{error}"

        evidence = Evidence(
            id=self._generate_id("EVID"),
            investigation_id=investigation_id,
            lead_id=lead_id,
            type=EvidenceType.TEST_OUTPUT,
            description=f"Test output for {test_name}",
            content=content,
            checksum=self._calculate_checksum(content),
            collected_at=datetime.utcnow(),
            verification_status="captured",
        )

        self.session.add(evidence)
        self.session.flush()

        return evidence

    def collect_execution_trace(
        self,
        investigation_id: str,
        lead_id: str,
        trace_data: dict[str, Any],
    ) -> Evidence:
        """Collect execution trace as evidence."""
        import json
        content = json.dumps(trace_data, indent=2)

        evidence = Evidence(
            id=self._generate_id("EVID"),
            investigation_id=investigation_id,
            lead_id=lead_id,
            type=EvidenceType.EXECUTION_TRACE,
            description="Execution trace from validation",
            content=content,
            checksum=self._calculate_checksum(content),
            collected_at=datetime.utcnow(),
            verification_status="captured",
        )

        self.session.add(evidence)
        self.session.flush()

        return evidence

    def collect_http_evidence(
        self,
        investigation_id: str,
        lead_id: str,
        request: dict[str, Any],
        response: dict[str, Any],
    ) -> Evidence:
        """Collect HTTP request/response as evidence."""
        import json

        content = f"""HTTP Request:
{json.dumps(request, indent=2)}

HTTP Response:
{json.dumps(response, indent=2)}
"""

        evidence = Evidence(
            id=self._generate_id("EVID"),
            investigation_id=investigation_id,
            lead_id=lead_id,
            type=EvidenceType.HTTP_REQUEST,
            description="HTTP request/response pair",
            content=content,
            checksum=self._calculate_checksum(content),
            collected_at=datetime.utcnow(),
            verification_status="captured",
        )

        self.session.add(evidence)
        self.session.flush()

        return evidence

    def collect_reproduction_script(
        self,
        investigation_id: str,
        finding_id: str,
        script_content: str,
        description: str = "",
    ) -> Evidence:
        """Collect reproduction script as evidence for a finding."""
        # Save script to file
        script_path = self.artifacts_dir / f"reproduction_{finding_id}.py"
        script_path.write_text(script_content)

        evidence = Evidence(
            id=self._generate_id("EVID"),
            investigation_id=investigation_id,
            finding_id=finding_id,
            type=EvidenceType.REPRODUCTION_SCRIPT,
            description=description or f"Reproduction script for {finding_id}",
            artifact_path=str(script_path),
            content=script_content,
            checksum=self._calculate_checksum(script_content),
            collected_at=datetime.utcnow(),
            verification_status="captured",
        )

        self.session.add(evidence)
        self.session.flush()

        return evidence

    def collect_agent_analysis(
        self,
        investigation_id: str,
        lead_id: str,
        analysis: dict[str, Any],
    ) -> Evidence:
        """Collect agent analysis as evidence."""
        import json
        content = json.dumps(analysis, indent=2)

        evidence = Evidence(
            id=self._generate_id("EVID"),
            investigation_id=investigation_id,
            lead_id=lead_id,
            type=EvidenceType.AGENT_ANALYSIS,
            description="Agent security analysis",
            content=content,
            checksum=self._calculate_checksum(content),
            collected_at=datetime.utcnow(),
            verification_status="captured",
        )

        self.session.add(evidence)
        self.session.flush()

        return evidence

    def _read_source_segment(
        self,
        source_file: str,
        line_start: int,
        line_end: int,
    ) -> str:
        """Read a segment of source code."""
        try:
            path = Path(source_file)
            if not path.exists():
                return f"[File not found: {source_file}]"

            lines = path.read_text().split("\n")
            start_idx = max(0, line_start - 1)
            end_idx = min(len(lines), line_end)

            return "\n".join(lines[start_idx:end_idx])
        except Exception as e:
            logger.error(f"Error reading source segment: {e}")
            return f"[Error reading file: {e}]"

    def _calculate_checksum(self, content: str) -> str:
        """Calculate SHA256 checksum of content."""
        return hashlib.sha256(content.encode()).hexdigest()

    def _generate_id(self, prefix: str) -> str:
        """Generate a unique ID."""
        import uuid
        return f"{prefix}-{uuid.uuid4().hex[:8].upper()}"