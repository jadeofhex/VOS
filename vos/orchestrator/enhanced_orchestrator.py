"""Enhanced orchestrator with dynamic agent spawning."""

import logging
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional

from vos.agents import AgentSwarm, AgentType, AgentContext
from vos.orchestrator.knowledge import KnowledgeManager
from vos.orchestrator.intent import IntentManager
from vos.orchestrator.fact import FactManager

logger = logging.getLogger(__name__)


class EnhancedOrchestrator:
    """Enhanced orchestrator with agent spawning and knowledge tracking."""

    def __init__(self, repository_path: str):
        self.repository_path = repository_path
        self.knowledge_manager = KnowledgeManager()
        self.intent_manager = IntentManager()
        self.fact_manager = FactManager()
        self.active_swarm: Optional[AgentSwarm] = None

    async def launch_investigation(
        self,
        investigation_id: str,
        objectives: list[dict[str, str]],
        max_agents: int = 5,
    ) -> dict:
        """Launch a full investigation with agent swarming.

        Args:
            investigation_id: Unique investigation ID
            objectives: List of objectives with type and description
            max_agents: Maximum concurrent agents

        Returns:
            Investigation results
        """
        logger.info(f"Launching investigation {investigation_id}")

        # Create intent
        intent = self.intent_manager.create_intent(
            investigation_id=investigation_id,
            description=f"Security investigation of {self.repository_path}",
            objectives=objectives,
        )

        # Create agent swarm
        self.active_swarm = AgentSwarm(max_concurrent=max_agents)

        # Launch swarm
        results = await self.active_swarm.launch_swarm(
            investigation_id=investigation_id,
            repository_path=self.repository_path,
            objectives=objectives,
        )

        # Process results
        findings = []
        leads = []

        for agent_id, result in results.items():
            if result.success:
                # Extract findings from agent output
                finding = self._extract_finding(agent_id, result)
                if finding:
                    findings.append(finding)

                # Extract leads
                lead = self._extract_lead(agent_id, result)
                if lead:
                    leads.append(lead)

                # Store in knowledge base
                self.knowledge_manager.store_result(
                    investigation_id=investigation_id,
                    agent_id=agent_id,
                    result=result,
                )

        # Update intent
        self.intent_manager.complete_intent(
            intent_id=intent["intent_id"],
            findings_count=len(findings),
            leads_count=len(leads),
        )

        logger.info(
            f"Investigation {investigation_id} complete: "
            f"{len(findings)} findings, {len(leads)} leads"
        )

        return {
            "investigation_id": investigation_id,
            "findings": findings,
            "leads": leads,
            "agents_run": len(results),
        }

    def _extract_finding(self, agent_id: str, result) -> Optional[dict]:
        """Extract finding from agent result."""
        if not result.output:
            return None

        # Simple extraction - in production, use LLM to parse
        output = result.output.lower()

        if "vulnerability" in output or "exploit" in output:
            return {
                "agent_id": agent_id,
                "type": "vulnerability",
                "description": result.output[:200],
                "confidence": result.confidence,
                "timestamp": datetime.utcnow().isoformat(),
            }

        return None

    def _extract_lead(self, agent_id: str, result) -> Optional[dict]:
        """Extract lead from agent result."""
        if not result.output:
            return None

        # Simple extraction - in production, use LLM to parse
        output = result.output.lower()

        if "potential" in output or "suspicious" in output or "concern" in output:
            return {
                "agent_id": agent_id,
                "type": "lead",
                "description": result.output[:200],
                "confidence": result.confidence,
                "timestamp": datetime.utcnow().isoformat(),
            }

        return None

    def get_knowledge_summary(self) -> dict:
        """Get summary of accumulated knowledge."""
        return {
            "facts_count": self.fact_manager.get_facts_count(),
            "intents_count": self.intent_manager.get_intents_count(),
            "knowledge_entries": self.knowledge_manager.get_entries_count(),
        }

    def spawn_specialized_agents(
        self,
        investigation_id: str,
        agent_types: list[str],
    ) -> list[str]:
        """Spawn specialized agents for specific tasks.

        Args:
            investigation_id: Investigation ID
            agent_types: List of agent types to spawn

        Returns:
            List of spawned agent IDs
        """
        if not self.active_swarm:
            raise RuntimeError("No active swarm. Launch investigation first.")

        agent_ids = []

        for agent_type_str in agent_types:
            # Map to agent type
            type_map = {
                "research": AgentType.RESEARCH,
                "analysis": AgentType.LANGUAGE,
                "exploit_dev": AgentType.AUTHORIZATION,
                "exploit_exec": AgentType.TESTING,
                "validation": AgentType.VALIDATION,
            }

            agent_type = type_map.get(agent_type_str, AgentType.RESEARCH)

            # Create agent (simplified - in production, use full context)
            context = AgentContext(
                investigation_id=investigation_id,
                task_id=f"task-{uuid.uuid4().hex[:8]}",
                repository_path=self.repository_path,
            )

            # This would create and run the agent
            # For now, just return a placeholder
            agent_ids.append(f"agent-{uuid.uuid4().hex[:8]}")

        return agent_ids