"""Agent communication and message passing system."""

import asyncio
import json
import logging
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

logger = logging.getLogger(__name__)


class MessageType(Enum):
    TASK_ASSIGN = "task_assign"
    TASK_RESULT = "task_result"
    TASK_UPDATE = "task_update"
    TASK_COMPLETE = "task_complete"
    TASK_FAILED = "task_failed"
    HELP_REQUEST = "help_request"
    HELP_RESPONSE = "help_response"
    FINDING_REPORT = "finding_report"
    EXPLOIT_REQUEST = "exploit_request"
    EXPLOIT_RESULT = "exploit_result"
    HYPOTHESIS_REQUEST = "hypothesis_request"
    HYPOTHESIS_RESPONSE = "hypothesis_response"
    STATUS_UPDATE = "status_update"
    SHUTDOWN = "shutdown"


@dataclass
class Message:
    """A message between agents."""
    id: str
    sender: str
    recipient: str
    type: MessageType
    payload: dict[str, Any]
    timestamp: float = field(default_factory=time.time)
    correlation_id: Optional[str] = None


class MessageBus:
    """Central message bus for agent communication."""

    def __init__(self):
        self._queues: dict[str, asyncio.Queue] = {}
        self._history: list[Message] = []
        self._subscribers: dict[str, list[str]] = {}  # topic -> [agent_ids]

    def register_agent(self, agent_id: str):
        """Register an agent with the message bus."""
        self._queues[agent_id] = asyncio.Queue()
        logger.debug(f"Agent registered: {agent_id}")

    def unregister_agent(self, agent_id: str):
        """Remove an agent from the message bus."""
        self._queues.pop(agent_id, None)

    async def send(self, message: Message):
        """Send a message to an agent."""
        self._history.append(message)

        if message.recipient in self._queues:
            await self._queues[message.recipient].put(message)
            logger.debug(f"Message sent: {message.id} -> {message.recipient}")
        else:
            logger.warning(f"Message target not found: {message.recipient}")

    async def broadcast(self, sender: str, msg_type: MessageType, payload: dict, topic: str = "all"):
        """Broadcast a message to all agents or a topic group."""
        message = Message(
            id=f"msg-{uuid.uuid4().hex[:8]}",
            sender=sender,
            recipient=topic,
            type=msg_type,
            payload=payload,
        )

        self._history.append(message)

        if topic == "all":
            for agent_id in self._queues:
                if agent_id != sender:
                    await self._queues[agent_id].put(message)
        elif topic in self._subscribers:
            for agent_id in self._subscribers[topic]:
                if agent_id in self._queues:
                    await self._queues[agent_id].put(message)

    async def receive(self, agent_id: str, timeout: Optional[float] = None) -> Optional[Message]:
        """Receive a message for an agent."""
        if agent_id not in self._queues:
            return None

        try:
            if timeout:
                return await asyncio.wait_for(
                    self._queues[agent_id].get(),
                    timeout=timeout,
                )
            return await self._queues[agent_id].get()
        except asyncio.TimeoutError:
            return None

    def get_history(self, limit: int = 100) -> list[Message]:
        """Get message history."""
        return self._history[-limit:]

    def get_messages_for(self, agent_id: str) -> list[Message]:
        """Get all messages involving an agent."""
        return [
            m for m in self._history
            if m.sender == agent_id or m.recipient == agent_id
        ]


class AgentBase:
    """Base class for all agents with communication support."""

    def __init__(self, agent_id: str, message_bus: MessageBus):
        self.agent_id = agent_id
        self.message_bus = message_bus
        self.message_bus.register_agent(agent_id)
        self._running = False
        self._task: Optional[asyncio.Task] = None

    async def start(self):
        """Start the agent's message loop."""
        self._running = True
        self._task = asyncio.create_task(self._message_loop())
        logger.info(f"Agent started: {self.agent_id}")

    async def stop(self):
        """Stop the agent."""
        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        self.message_bus.unregister_agent(self.agent_id)
        logger.info(f"Agent stopped: {self.agent_id}")

    async def send_message(self, recipient: str, msg_type: MessageType, payload: dict, correlation_id: Optional[str] = None):
        """Send a message to another agent."""
        message = Message(
            id=f"msg-{uuid.uuid4().hex[:8]}",
            sender=self.agent_id,
            recipient=recipient,
            type=msg_type,
            payload=payload,
            correlation_id=correlation_id,
        )
        await self.message_bus.send(message)
        return message

    async def broadcast(self, msg_type: MessageType, payload: dict, topic: str = "all"):
        """Broadcast a message."""
        await self.message_bus.broadcast(self.agent_id, msg_type, payload, topic)

    async def wait_for_message(self, timeout: Optional[float] = None) -> Optional[Message]:
        """Wait for an incoming message."""
        return await self.message_bus.receive(self.agent_id, timeout)

    async def _message_loop(self):
        """Main message processing loop. Override in subclasses."""
        while self._running:
            message = await self.wait_for_message(timeout=1.0)
            if message:
                await self.handle_message(message)

    async def handle_message(self, message: Message):
        """Handle an incoming message. Override in subclasses."""
        logger.debug(f"[{self.agent_id}] Received: {message.type.value} from {message.sender}")


class OrchestratorAgent(AgentBase):
    """The orchestrator agent that coordinates all other agents."""

    def __init__(self, message_bus: MessageBus, max_agents: int = 5):
        super().__init__("orchestrator", message_bus)
        self.max_agents = max_agents
        self.active_agents: dict[str, str] = {}  # agent_id -> role
        self.completed_tasks: list[dict] = []
        self.findings: list[dict] = []

    async def assign_task(self, agent_id: str, role: str, task: dict):
        """Assign a task to an agent."""
        self.active_agents[agent_id] = role
        await self.send_message(
            agent_id,
            MessageType.TASK_ASSIGN,
            {
                "task": task,
                "role": role,
                "orchestrator": self.agent_id,
            },
        )

    async def handle_message(self, message: Message):
        """Handle messages from agents."""
        if message.type == MessageType.TASK_COMPLETE:
            self.completed_tasks.append(message.payload)
            logger.info(f"[ORCHESTRATOR] Task completed by {message.sender}")

            # Check if we should spawn more agents
            await self._check_need_more_agents()

        elif message.type == MessageType.TASK_FAILED:
            logger.warning(f"[ORCHESTRATOR] Task failed by {message.sender}: {message.payload.get('error')}")

        elif message.type == MessageType.FINDING_REPORT:
            self.findings.append(message.payload)
            logger.info(f"[ORCHESTRATOR] New finding from {message.sender}")

        elif message.type == MessageType.HELP_REQUEST:
            # Another agent needs help - could spawn a specialist
            logger.info(f"[ORCHESTRATOR] Help request from {message.sender}")

        elif message.type == MessageType.STATUS_UPDATE:
            logger.debug(f"[ORCHESTRATOR] Status from {message.sender}: {message.payload.get('status')}")

    async def _check_need_more_agents(self):
        """Check if we need to spawn more agents based on findings."""
        # This would be implemented based on investigation logic
        pass

    def get_status(self) -> dict:
        """Get orchestrator status."""
        return {
            "active_agents": len(self.active_agents),
            "completed_tasks": len(self.completed_tasks),
            "findings": len(self.findings),
            "max_agents": self.max_agents,
        }