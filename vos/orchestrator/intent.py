"""Intent management for investigations."""

import logging
from datetime import datetime
from typing import Optional

logger = logging.getLogger(__name__)


class IntentManager:
    """Manages investigation intents and objectives."""

    def __init__(self):
        self.intents: list[dict] = []

    def create_intent(
        self,
        investigation_id: str,
        description: str,
        objectives: list[dict[str, str]],
    ) -> dict:
        """Create a new investigation intent."""
        intent = {
            "intent_id": f"intent-{datetime.utcnow().timestamp()}",
            "investigation_id": investigation_id,
            "description": description,
            "objectives": objectives,
            "status": "active",
            "created_at": datetime.utcnow().isoformat(),
            "completed_at": None,
            "findings_count": 0,
            "leads_count": 0,
        }

        self.intents.append(intent)
        logger.info(f"Created intent for {investigation_id}")

        return intent

    def complete_intent(
        self,
        intent_id: str,
        findings_count: int = 0,
        leads_count: int = 0,
    ) -> bool:
        """Mark an intent as completed."""
        for intent in self.intents:
            if intent["intent_id"] == intent_id:
                intent["status"] = "completed"
                intent["completed_at"] = datetime.utcnow().isoformat()
                intent["findings_count"] = findings_count
                intent["leads_count"] = leads_count
                logger.info(f"Completed intent {intent_id}")
                return True

        return False

    def get_intent(self, intent_id: str) -> Optional[dict]:
        """Get an intent by ID."""
        for intent in self.intents:
            if intent["intent_id"] == intent_id:
                return intent
        return None

    def get_intents_count(self) -> int:
        """Get total number of intents."""
        return len(self.intents)

    def get_active_intents(self) -> list[dict]:
        """Get all active intents."""
        return [i for i in self.intents if i["status"] == "active"]