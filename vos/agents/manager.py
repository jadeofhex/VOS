"""Agent manager for orchestrating multiple agents."""

import logging
import uuid
from datetime import datetime
from typing import Optional

from vos.agents.base import Agent, AgentType, AgentState, AgentContext, AgentResult

logger = logging.getLogger(__name__)


class AgentManager:
    """Manages agent lifecycle and coordination."""

    def __init__(self, max_concurrent: int = 5):
        self.max_concurrent = max_concurrent
        self._agents: dict[str, Agent] = {}
        self._results: dict[str, AgentResult] = {}

    def create_agent(
        self,
        agent_type: AgentType,
        objective: str,
        context: AgentContext,
    ) -> Agent:
        """Create a new agent."""
        agent_id = f"agent-{uuid.uuid4().hex[:8]}"

        # Create appropriate agent based on type
        agent = self._create_agent_for_type(agent_id, agent_type, objective, context)

        self._agents[agent_id] = agent
        logger.info(f"Created {agent_type.value} agent: {agent_id}")

        return agent

    def _create_agent_for_type(
        self,
        agent_id: str,
        agent_type: AgentType,
        objective: str,
        context: AgentContext,
    ) -> Agent:
        """Create an agent of a specific type."""
        # Import specialized agents
        from vos.agents.specialized import (
            ResearchAgent,
            SourceCodeAnalysisAgent,
            ExploitDevelopmentAgent,
            ExploitExecutionAgent,
            ValidationAgent,
        )
        from vos.agents.exploit_crafter import ExploitCrafterAgent
        from vos.agents.runtime_tester import RuntimeTestingAgent

        # Create appropriate specialized agent
        if agent_type == AgentType.RESEARCH:
            return ResearchAgent(agent_id, objective, context)
        elif agent_type == AgentType.LANGUAGE:
            return SourceCodeAnalysisAgent(agent_id, objective, context)
        elif agent_type == AgentType.EXPLOIT_CHAINS:
            return ExploitCrafterAgent(agent_id, objective, context)
        elif agent_type in [AgentType.AUTHORIZATION, AgentType.AUTHENTICATION]:
            return ExploitDevelopmentAgent(agent_id, objective, context)
        elif agent_type == AgentType.TESTING:
            return RuntimeTestingAgent(agent_id, objective, context)
        elif agent_type == AgentType.VALIDATION:
            return ValidationAgent(agent_id, objective, context)
        else:
            # Default to base agent for other types
            return Agent(agent_id, agent_type, objective, context)

    async def run_agent(self, agent_id: str) -> AgentResult:
        """Run a single agent."""
        agent = self._agents.get(agent_id)

        if not agent:
            raise ValueError(f"Agent not found: {agent_id}")

        # Initialize if needed
        if agent.state == AgentState.CREATED:
            await agent.initialize()

        # Run the agent
        result = await agent.run()
        self._results[agent_id] = result

        return result

    async def run_agents_parallel(self, agent_ids: list[str]) -> dict[str, AgentResult]:
        """Run multiple agents in parallel."""
        import asyncio

        tasks = [self.run_agent(agent_id) for agent_id in agent_ids]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        return {
            agent_id: result
            for agent_id, result in zip(agent_ids, results)
            if not isinstance(result, Exception)
        }

    def get_agent(self, agent_id: str) -> Optional[Agent]:
        """Get an agent by ID."""
        return self._agents.get(agent_id)

    def get_result(self, agent_id: str) -> Optional[AgentResult]:
        """Get an agent's result."""
        return self._results.get(agent_id)

    def list_agents(self, state: Optional[AgentState] = None) -> list[Agent]:
        """List agents, optionally filtered by state."""
        agents = list(self._agents.values())

        if state:
            agents = [a for a in agents if a.state == state]

        return agents

    def get_active_count(self) -> int:
        """Get count of active agents."""
        return sum(
            1 for agent in self._agents.values()
            if agent.state in [AgentState.RUNNING, AgentState.INITIALIZED]
        )

    def can_spawn_more(self) -> bool:
        """Check if we can spawn more agents."""
        return self.get_active_count() < self.max_concurrent