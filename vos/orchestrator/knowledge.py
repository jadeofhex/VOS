"""Knowledge management for investigations."""

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)


class KnowledgeManager:
    """Manages knowledge accumulated during investigations."""

    def __init__(self, storage_path: Optional[Path] = None):
        self.storage_path = storage_path or Path("~/.vos/knowledge").expanduser()
        self.storage_path.mkdir(parents=True, exist_ok=True)
        self.entries: list[dict] = []

    def store_result(
        self,
        investigation_id: str,
        agent_id: str,
        result: Any,
    ) -> str:
        """Store investigation result in knowledge base."""
        entry = {
            "id": f"knowledge-{datetime.utcnow().timestamp()}",
            "investigation_id": investigation_id,
            "agent_id": agent_id,
            "timestamp": datetime.utcnow().isoformat(),
            "result": {
                "success": result.success,
                "confidence": result.confidence,
                "output": result.output[:500] if result.output else None,
                "evidence": result.evidence,
            },
        }

        self.entries.append(entry)
        self._save()

        logger.debug(f"Stored knowledge entry for {investigation_id}")
        return entry["id"]

    def store_fact(
        self,
        investigation_id: str,
        fact_type: str,
        content: str,
        confidence: float = 1.0,
    ) -> str:
        """Store a fact in the knowledge base."""
        entry = {
            "id": f"fact-{datetime.utcnow().timestamp()}",
            "investigation_id": investigation_id,
            "type": "fact",
            "fact_type": fact_type,
            "content": content,
            "confidence": confidence,
            "timestamp": datetime.utcnow().isoformat(),
        }

        self.entries.append(entry)
        self._save()

        return entry["id"]

    def query(
        self,
        investigation_id: Optional[str] = None,
        fact_type: Optional[str] = None,
        limit: int = 100,
    ) -> list[dict]:
        """Query knowledge base."""
        results = self.entries

        if investigation_id:
            results = [e for e in results if e.get("investigation_id") == investigation_id]

        if fact_type:
            results = [e for e in results if e.get("fact_type") == fact_type]

        return results[:limit]

    def get_entries_count(self) -> int:
        """Get total number of knowledge entries."""
        return len(self.entries)

    def _save(self):
        """Save knowledge base to disk."""
        try:
            knowledge_file = self.storage_path / "knowledge.json"
            with open(knowledge_file, "w") as f:
                json.dump(self.entries, f, indent=2)
        except Exception as e:
            logger.error(f"Failed to save knowledge base: {e}")

    def _load(self):
        """Load knowledge base from disk."""
        try:
            knowledge_file = self.storage_path / "knowledge.json"
            if knowledge_file.exists():
                with open(knowledge_file) as f:
                    self.entries = json.load(f)
        except Exception as e:
            logger.error(f"Failed to load knowledge base: {e}")