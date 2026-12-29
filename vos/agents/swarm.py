"""Agent swarming for parallel security investigation."""

import logging
from typing import Optional

from vos.agents.base import AgentType, AgentContext, AgentResult
from vos.agents.manager import AgentManager

logger = logging.getLogger(__name__)


class AgentSwarm:
    """Manages a swarm of agents for parallel investigation."""

    def __init__(self, max_concurrent: int = 10):
        self.manager = AgentManager(max_concurrent=max_concurrent)
        self.swarm_id: Optional[str] = None

    async def launch_swarm(
        self,
        investigation_id: str,
        repository_path: str,
        objectives: list[dict[str, str]],
    ) -> dict[str, AgentResult]:
        """Launch a swarm of agents with different objectives.

        Args:
            investigation_id: Investigation ID
            repository_path: Path to repository
            objectives: List of {"type": "research|analysis|exploit_dev|exploit_exec", "objective": "..."}

        Returns:
            Dictionary of agent_id -> AgentResult
        """
        import uuid

        self.swarm_id = f"swarm-{uuid.uuid4().hex[:8]}"
        logger.info(f"Launching swarm {self.swarm_id} with {len(objectives)} agents")

        # Create context
        context = AgentContext(
            investigation_id=investigation_id,
            task_id=self.swarm_id,
            repository_path=repository_path,
        )

        # Create agents
        agent_ids = []
        for obj in objectives:
            agent_type_str = obj.get("type", "research")
            objective_text = obj.get("objective", "Investigate security issues")

            # Map to agent type
            type_map = {
                "research": AgentType.RESEARCH,
                "analysis": AgentType.LANGUAGE,
                "exploit_dev": AgentType.AUTHORIZATION,
                "exploit_exec": AgentType.TESTING,
                "validation": AgentType.VALIDATION,
            }

            agent_type = type_map.get(agent_type_str, AgentType.RESEARCH)

            agent = self.manager.create_agent(
                agent_type=agent_type,
                objective=objective_text,
                context=context,
            )

            agent_ids.append(agent.agent_id)
            logger.info(f"Created {agent_type.value} agent: {agent.agent_id}")

        # Run all agents in parallel
        results = await self.manager.run_agents_parallel(agent_ids)

        logger.info(f"Swarm {self.swarm_id} completed: {len(results)} results")

        return results

    async def launch_research_swarm(
        self,
        investigation_id: str,
        repository_path: str,
    ) -> dict[str, AgentResult]:
        """Launch a swarm focused on research."""
        objectives = [
            {"type": "research", "objective": "Generate security hypotheses and identify attack surfaces"},
            {"type": "analysis", "objective": "Analyze source code for vulnerabilities and security weaknesses"},
            {"type": "exploit_dev", "objective": "Develop exploit strategies for identified weaknesses"},
        ]

        return await self.launch_swarm(investigation_id, repository_path, objectives)

    async def launch_validation_swarm(
        self,
        investigation_id: str,
        repository_path: str,
    ) -> dict[str, AgentResult]:
        """Launch a swarm focused on validation."""
        objectives = [
            {"type": "validation", "objective": "Validate findings and confirm vulnerability existence"},
            {"type": "exploit_exec", "objective": "Execute controlled tests to verify exploitability"},
        ]

        return await self.launch_swarm(investigation_id, repository_path, objectives)

    async def launch_full_swarm(
        self,
        investigation_id: str,
        repository_path: str,
    ) -> dict[str, AgentResult]:
        """Launch a comprehensive swarm with all agent types."""
        objectives = [
            {"type": "research", "objective": "Generate comprehensive security hypotheses"},
            {"type": "analysis", "objective": "Deep source code analysis for vulnerabilities"},
            {"type": "exploit_dev", "objective": "Develop proof-of-concept exploits"},
            {"type": "exploit_exec", "objective": "Execute controlled exploit testing"},
            {"type": "validation", "objective": "Validate all findings with evidence"},
        ]

        return await self.launch_swarm(investigation_id, repository_path, objectives)

    def get_results(self) -> dict[str, AgentResult]:
        """Get all results from the swarm."""
        # This would aggregate results from all agents
        return {}