"""Base agent implementation."""

import logging
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Optional

logger = logging.getLogger(__name__)


class AgentType(Enum):
    """Types of specialized agents."""
    REPOSITORY = "repository"
    ARCHITECTURE = "architecture"
    LANGUAGE = "language"
    ENDPOINTS = "endpoints"
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    DATAFLOW = "dataflow"
    BUSINESS_LOGIC = "business_logic"
    DEPENDENCIES = "dependencies"
    RESEARCH = "research"
    EXPLOIT_CHAINS = "exploit_chains"
    TESTING = "testing"
    RUNTIME = "runtime"
    VALIDATION = "validation"
    EVIDENCE = "evidence"
    REPORT = "report"


class AgentState(Enum):
    """Agent lifecycle states."""
    CREATED = "created"
    INITIALIZED = "initialized"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class AgentContext:
    """Context for an agent's execution."""
    investigation_id: str
    task_id: str
    repository_path: str
    relevant_files: list[str] = field(default_factory=list)
    knowledge_context: dict[str, Any] = field(default_factory=dict)
    tool_permissions: list[str] = field(default_factory=list)
    resource_budget: dict[str, Any] = field(default_factory=dict)


@dataclass
class AgentResult:
    """Result from an agent's execution."""
    success: bool
    output: Any
    confidence: float
    evidence: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)


class Agent:
    """Base agent class."""

    def __init__(
        self,
        agent_id: str,
        agent_type: AgentType,
        objective: str,
        context: AgentContext,
    ):
        self.agent_id = agent_id
        self.agent_type = agent_type
        self.objective = objective
        self.context = context
        self.state = AgentState.CREATED
        self.created_at = datetime.utcnow()
        self.started_at: Optional[datetime] = None
        self.completed_at: Optional[datetime] = None

    async def initialize(self) -> bool:
        """Initialize the agent."""
        try:
            self.state = AgentState.INITIALIZED
            logger.info(f"Agent {self.agent_id} initialized")
            return True
        except Exception as e:
            logger.error(f"Agent {self.agent_id} initialization failed: {e}")
            self.state = AgentState.FAILED
            return False

    async def execute(self) -> AgentResult:
        """Execute the agent's task. Must be implemented by subclasses."""
        raise NotImplementedError("Subclasses must implement execute()")

    async def run(self) -> AgentResult:
        """Run the agent through its lifecycle."""
        try:
            self.state = AgentState.RUNNING
            self.started_at = datetime.utcnow()

            result = await self.execute()

            self.state = AgentState.COMPLETED
            self.completed_at = datetime.utcnow()

            return result

        except Exception as e:
            logger.error(f"Agent {self.agent_id} execution failed: {e}")
            self.state = AgentState.FAILED
            self.completed_at = datetime.utcnow()

            return AgentResult(
                success=False,
                output=None,
                confidence=0.0,
                errors=[str(e)],
            )

    def cancel(self):
        """Cancel the agent."""
        self.state = AgentState.CANCELLED
        logger.info(f"Agent {self.agent_id} cancelled")

    def pause(self):
        """Pause the agent."""
        self.state = AgentState.PAUSED
        logger.info(f"Agent {self.agent_id} paused")

    def resume(self):
        """Resume the agent."""
        self.state = AgentState.RUNNING
        logger.info(f"Agent {self.agent_id} resumed")