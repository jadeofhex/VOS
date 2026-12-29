"""Fact management for investigations."""

import logging
from datetime import datetime
from typing import Optional

logger = logging.getLogger(__name__)


class FactManager:
    """Manages facts discovered during investigations."""

    def __init__(self):
        self.facts: list[dict] = []

    def add_fact(
        self,
        investigation_id: str,
        fact_type: str,
        content: str,
        confidence: float = 1.0,
        source: Optional[str] = None,
    ) -> dict:
        """Add a fact to the knowledge base."""
        fact = {
            "fact_id": f"fact-{datetime.utcnow().timestamp()}",
            "investigation_id": investigation_id,
            "fact_type": fact_type,
            "content": content,
            "confidence": confidence,
            "source": source,
            "timestamp": datetime.utcnow().isoformat(),
        }

        self.facts.append(fact)
        logger.debug(f"Added fact: {fact_type}")

        return fact

    def get_facts(
        self,
        investigation_id: Optional[str] = None,
        fact_type: Optional[str] = None,
        min_confidence: float = 0.0,
    ) -> list[dict]:
        """Get facts matching criteria."""
        results = self.facts

        if investigation_id:
            results = [f for f in results if f["investigation_id"] == investigation_id]

        if fact_type:
            results = [f for f in results if f["fact_type"] == fact_type]

        results = [f for f in results if f["confidence"] >= min_confidence]

        return results

    def get_facts_count(self) -> int:
        """Get total number of facts."""
        return len(self.facts)

    def get_high_confidence_facts(self, threshold: float = 0.8) -> list[dict]:
        """Get facts with high confidence."""
        return [f for f in self.facts if f["confidence"] >= threshold]