"""Graph-based Multi-Agent Orchestrator.

Inspired by LangGraph's stateful graph execution model, but built from scratch
for VOS's security testing pipeline. Provides:

- Stateful graph execution with nodes (agents) and edges (dependencies)
- Parallel execution of independent nodes
- Conditional branching based on results
- Checkpointing for resumable engagements
- State persistence across phases
- Automatic retry with exponential backoff
- Resource-aware scheduling (memory/CPU limits)

Architecture:
    ┌─────────┐     ┌──────────┐     ┌──────────────┐
    │  Recon   │────▶│ Analysis │────▶│ Exploitation │
    └─────────┘     └──────────┘     └──────┬───────┘
                                            │
                 ┌──────────┐     ┌────────▼───────┐
                 │ Reporting │◀────│  Validation    │
                 └──────────┘     └────────────────┘
"""

import asyncio
import json
import logging
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)


# =============================================================================
# Graph Data Model
# =============================================================================


class NodeStatus(Enum):
    """Status of a node in the graph."""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    RETRYING = "retrying"


class EdgeType(Enum):
    """Type of edge between nodes."""
    DEPENDENCY = "dependency"       # B must wait for A
    CONDITIONAL = "conditional"     # B runs only if condition met
    FALLBACK = "fallback"           # B runs if A fails


@dataclass
class GraphNode:
    """A node in the orchestration graph (represents an agent task)."""
    id: str
    name: str
    agent_type: str
    objective: str
    status: NodeStatus = NodeStatus.PENDING
    result: Any = None
    error: str = ""
    started_at: Optional[float] = None
    completed_at: Optional[float] = None
    duration_seconds: float = 0.0
    retry_count: int = 0
    max_retries: int = 2
    depends_on: list[str] = field(default_factory=list)
    config: dict = field(default_factory=dict)


@dataclass
class GraphEdge:
    """An edge between two nodes in the graph."""
    source: str
    target: str
    edge_type: EdgeType = EdgeType.DEPENDENCY
    condition: Optional[Callable] = None  # For conditional edges


@dataclass
class OrchestratorState:
    """Shared state passed between nodes during execution."""
    investigation_id: str
    target_path: str
    target_name: str = ""
    target_url: str = ""
    
    # Findings accumulated across phases
    static_findings: list[dict] = field(default_factory=list)
    dynamic_findings: list[dict] = field(default_factory=list)
    confirmed_vulnerabilities: list[dict] = field(default_factory=list)
    attack_chains: list[dict] = field(default_factory=list)
    
    # Docker target info
    docker_target: Optional[dict] = None
    
    # Phase results
    phase_results: dict[str, Any] = field(default_factory=dict)
    
    # Timing
    started_at: str = field(default_factory=lambda: datetime.utcnow().isoformat())
    completed_at: str = ""
    duration_seconds: float = 0.0
    
    # Metadata
    metadata: dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> dict:
        return {
            "investigation_id": self.investigation_id,
            "target_path": self.target_path,
            "target_name": self.target_name,
            "target_url": self.target_url,
            "static_findings_count": len(self.static_findings),
            "dynamic_findings_count": len(self.dynamic_findings),
            "confirmed_count": len(self.confirmed_vulnerabilities),
            "attack_chains_count": len(self.attack_chains),
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "duration_seconds": self.duration_seconds,
        }


@dataclass
class Checkpoint:
    """A checkpoint for resumable engagements."""
    id: str
    investigation_id: str
    node_id: str
    state: OrchestratorState
    completed_nodes: list[str]
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())
    
    def save(self, path: Path):
        """Save checkpoint to disk."""
        data = {
            "id": self.id,
            "investigation_id": self.investigation_id,
            "node_id": self.node_id,
            "completed_nodes": self.completed_nodes,
            "timestamp": self.timestamp,
            "state": self.state.to_dict(),
        }
        path.mkdir(parents=True, exist_ok=True)
        (path / f"{self.id}.json").write_text(json.dumps(data, indent=2, default=str))
    
    @classmethod
    def load(cls, path: Path) -> "Checkpoint":
        """Load checkpoint from disk."""
        data = json.loads(path.read_text())
        state = OrchestratorState(
            investigation_id=data["state"]["investigation_id"],
            target_path=data["state"]["target_path"],
            target_name=data["state"].get("target_name", ""),
            target_url=data["state"].get("target_url", ""),
        )
        return cls(
            id=data["id"],
            investigation_id=data["investigation_id"],
            node_id=data["node_id"],
            state=state,
            completed_nodes=data["completed_nodes"],
            timestamp=data["timestamp"],
        )


# =============================================================================
# Graph Orchestrator
# =============================================================================


class GraphOrchestrator:
    """Graph-based multi-agent orchestrator with stateful execution.
    
    Usage:
        orchestrator = GraphOrchestrator()
        
        # Build the graph
        orchestrator.add_node("recon", "Reconnaissance", "research", "Discover attack surface")
        orchestrator.add_node("analysis", "Code Analysis", "language", "Analyze source code")
        orchestrator.add_node("exploit", "Exploitation", "testing", "Test exploits")
        orchestrator.add_node("report", "Reporting", "report", "Generate report")
        
        orchestrator.add_edge("recon", "analysis")
        orchestrator.add_edge("analysis", "exploit")
        orchestrator.add_edge("exploit", "report")
        
        # Register node handlers
        orchestrator.register_handler("recon", my_recon_handler)
        orchestrator.register_handler("analysis", my_analysis_handler)
        orchestrator.register_handler("exploit", my_exploit_handler)
        orchestrator.register_handler("report", my_report_handler)
        
        # Run
        state = await orchestrator.run(target_path="/path/to/target")
    """
    
    def __init__(
        self,
        max_concurrent: int = 3,
        max_retries: int = 2,
        checkpoint_dir: Optional[Path] = None,
        resource_limits: Optional[dict] = None,
    ):
        self.max_concurrent = max_concurrent
        self.max_retries = max_retries
        self.checkpoint_dir = checkpoint_dir
        
        # Graph structure
        self._nodes: dict[str, GraphNode] = {}
        self._edges: list[GraphEdge] = []
        self._handlers: dict[str, Callable] = {}
        
        # Execution state
        self._state: Optional[OrchestratorState] = None
        self._checkpoints: list[Checkpoint] = []
        
        # Resource limits
        self.resource_limits = resource_limits or {
            "max_memory_mb": 512,
            "max_cpu_percent": 50,
        }
        
        # Statistics
        self._stats = {
            "nodes_executed": 0,
            "nodes_failed": 0,
            "nodes_retried": 0,
            "total_duration": 0.0,
        }

        # Live observers (console progress, UI hooks). Listener errors never
        # break graph execution.
        self._node_listeners: list[Callable] = []
    
    # =========================================================================
    # Graph Construction
    # =========================================================================
    
    def add_node(
        self,
        node_id: str,
        name: str,
        agent_type: str,
        objective: str,
        max_retries: int = 2,
        config: Optional[dict] = None,
    ):
        """Add a node to the graph."""
        self._nodes[node_id] = GraphNode(
            id=node_id,
            name=name,
            agent_type=agent_type,
            objective=objective,
            max_retries=max_retries,
            config=config or {},
        )
        logger.debug(f"Added node: {node_id} ({name})")
    
    def add_edge(
        self,
        source: str,
        target: str,
        edge_type: EdgeType = EdgeType.DEPENDENCY,
        condition: Optional[Callable] = None,
    ):
        """Add an edge between nodes."""
        self._edges.append(GraphEdge(
            source=source,
            target=target,
            edge_type=edge_type,
            condition=condition,
        ))
        logger.debug(f"Added edge: {source} -> {target} ({edge_type.value})")
    
    def register_handler(self, node_id: str, handler: Callable):
        """Register an async handler function for a node."""
        self._handlers[node_id] = handler

    def add_node_listener(self, listener: Callable):
        """Register a callback fired on node status changes.

        The listener receives ``(node_id, event, node)`` where event is one
        of ``started`` / ``completed`` / ``failed``. Listener exceptions are
        swallowed so a broken UI can never kill a run.
        """
        self._node_listeners.append(listener)

    def _fire_node_listeners(self, node: "GraphNode", event: str):
        for listener in list(self._node_listeners):
            try:
                listener(node.id, event, node)
            except Exception:
                logger.debug(
                    f"[ORCHESTRATOR] node listener failed on {event}",
                    exc_info=True,
                )
    
    def _get_ready_nodes(self) -> list[str]:
        """Get nodes that are ready to execute (all dependencies satisfied)."""
        ready = []
        for node_id, node in self._nodes.items():
            if node.status != NodeStatus.PENDING:
                continue
            
            # Check all dependency edges
            deps_satisfied = True
            for edge in self._edges:
                if edge.target != node_id:
                    continue
                
                source_node = self._nodes.get(edge.source)
                if not source_node:
                    continue
                
                if edge.edge_type == EdgeType.DEPENDENCY:
                    if source_node.status != NodeStatus.COMPLETED:
                        deps_satisfied = False
                        break
                
                elif edge.edge_type == EdgeType.CONDITIONAL:
                    if source_node.status != NodeStatus.COMPLETED:
                        deps_satisfied = False
                        break
                    # Evaluate condition
                    if edge.condition and not edge.condition(source_node.result, self._state):
                        node.status = NodeStatus.SKIPPED
                        deps_satisfied = False
                        break
                
                elif edge.edge_type == EdgeType.FALLBACK:
                    if source_node.status == NodeStatus.FAILED:
                        # Fallback node should run
                        pass
                    elif source_node.status == NodeStatus.COMPLETED:
                        # Source succeeded, skip fallback
                        node.status = NodeStatus.SKIPPED
                        deps_satisfied = False
                        break
            
            if deps_satisfied:
                ready.append(node_id)
        
        return ready
    
    def _get_dependents(self, node_id: str) -> list[str]:
        """Get all nodes that depend on the given node."""
        dependents = []
        for edge in self._edges:
            if edge.source == node_id:
                dependents.append(edge.target)
        return dependents
    
    # =========================================================================
    # Execution
    # =========================================================================
    
    async def run(
        self,
        target_path: str,
        target_name: str = "",
        target_url: str = "",
        resume_from: Optional[str] = None,
    ) -> OrchestratorState:
        """Run the full orchestration graph.
        
        Args:
            target_path: Path to target repository
            target_name: Name of the target (e.g., 'juice-shop')
            target_url: URL of running target (if already launched)
            resume_from: Node ID to resume from (for checkpointed runs)
        
        Returns:
            Final OrchestratorState with all results
        """
        start_time = time.time()
        
        # Initialize state
        self._state = OrchestratorState(
            investigation_id=f"inv-{uuid.uuid4().hex[:8]}",
            target_path=target_path,
            target_name=target_name,
            target_url=target_url,
        )
        
        # Reset all nodes
        for node in self._nodes.values():
            node.status = NodeStatus.PENDING
            node.result = None
            node.error = ""
            node.retry_count = 0
        
        # Resume from checkpoint if specified
        completed_nodes = set()
        if resume_from and resume_from in self._nodes:
            # Mark all nodes before resume_from as completed
            for node_id in self._nodes:
                if node_id != resume_from:
                    # Check if it's a dependency of resume_from
                    is_dep = False
                    for edge in self._edges:
                        if edge.target == resume_from and edge.source == node_id:
                            is_dep = True
                            break
                    if is_dep:
                        self._nodes[node_id].status = NodeStatus.COMPLETED
                        completed_nodes.add(node_id)
        
        logger.info(f"[ORCHESTRATOR] Starting graph execution for {target_name or target_path}")
        logger.info(f"[ORCHESTRATOR] Nodes: {len(self._nodes)}, Edges: {len(self._edges)}")
        
        # Execute graph
        while True:
            ready = self._get_ready_nodes()
            
            if not ready:
                # Check if all nodes are done
                all_done = all(
                    n.status in (NodeStatus.COMPLETED, NodeStatus.FAILED, NodeStatus.SKIPPED)
                    for n in self._nodes.values()
                )
                if all_done:
                    break
                
                # Check for deadlocks
                running = [n for n in self._nodes.values() if n.status == NodeStatus.RUNNING]
                if not running:
                    logger.error("[ORCHESTRATOR] Deadlock detected - no ready nodes and none running")
                    break
                
                # Wait for running nodes
                await asyncio.sleep(0.5)
                continue
            
            # Execute ready nodes in parallel (up to max_concurrent)
            batch = ready[:self.max_concurrent]
            
            # Create tasks for parallel execution
            tasks = []
            for node_id in batch:
                node = self._nodes[node_id]
                node.status = NodeStatus.RUNNING
                node.started_at = time.time()
                self._fire_node_listeners(node, "started")
                tasks.append(self._execute_node(node_id))
            
            # Wait for batch to complete
            results = await asyncio.gather(*tasks, return_exceptions=True)
            
            # Process results
            for node_id, result in zip(batch, results):
                node = self._nodes[node_id]
                node.completed_at = time.time()
                node.duration_seconds = node.completed_at - (node.started_at or node.completed_at)
                
                if isinstance(result, Exception):
                    node.status = NodeStatus.FAILED
                    node.error = str(result)
                    self._stats["nodes_failed"] += 1
                    logger.error(f"[ORCHESTRATOR] Node {node_id} failed: {result}")
                    self._fire_node_listeners(node, "failed")
                else:
                    node.status = NodeStatus.COMPLETED
                    node.result = result
                    self._stats["nodes_executed"] += 1
                    logger.info(f"[ORCHESTRATOR] Node {node_id} completed in {node.duration_seconds:.2f}s")
                    self._fire_node_listeners(node, "completed")
            
            # Save checkpoint after each batch
            if self.checkpoint_dir:
                self._save_checkpoint()
        
        # Finalize
        self._state.completed_at = datetime.utcnow().isoformat()
        self._state.duration_seconds = time.time() - start_time
        self._stats["total_duration"] = self._state.duration_seconds
        
        logger.info(
            f"[ORCHESTRATOR] Complete: {self._stats['nodes_executed']} nodes executed, "
            f"{self._stats['nodes_failed']} failed, "
            f"{self._state.duration_seconds:.2f}s total"
        )
        
        return self._state
    
    async def _execute_node(self, node_id: str) -> Any:
        """Execute a single node with retry logic."""
        node = self._nodes[node_id]
        handler = self._handlers.get(node_id)
        
        if not handler:
            raise ValueError(f"No handler registered for node: {node_id}")
        
        for attempt in range(node.max_retries + 1):
            try:
                if attempt > 0:
                    node.status = NodeStatus.RETRYING
                    node.retry_count = attempt
                    self._stats["nodes_retried"] += 1
                    
                    # Exponential backoff
                    wait_time = min(2 ** attempt, 30)
                    logger.info(f"[ORCHESTRATOR] Retrying {node_id} (attempt {attempt + 1}, waiting {wait_time}s)")
                    await asyncio.sleep(wait_time)
                
                # Execute handler with state
                result = await handler(node, self._state)
                return result
                
            except Exception as e:
                if attempt == node.max_retries:
                    raise
                logger.warning(f"[ORCHESTRATOR] Node {node_id} failed (attempt {attempt + 1}): {e}")
        
        raise RuntimeError(f"Node {node_id} exhausted all retries")
    
    # =========================================================================
    # Checkpointing
    # =========================================================================
    
    def _save_checkpoint(self):
        """Save current state as a checkpoint."""
        if not self._state:
            return
        
        completed = [
            node_id for node_id, node in self._nodes.items()
            if node.status == NodeStatus.COMPLETED
        ]
        
        checkpoint = Checkpoint(
            id=f"ckpt-{uuid.uuid4().hex[:8]}",
            investigation_id=self._state.investigation_id,
            node_id="current",
            state=self._state,
            completed_nodes=completed,
        )
        
        self._checkpoints.append(checkpoint)
        
        if self.checkpoint_dir:
            checkpoint.save(self.checkpoint_dir)
            logger.debug(f"[ORCHESTRATOR] Checkpoint saved: {checkpoint.id}")
    
    def get_checkpoint(self, checkpoint_id: str) -> Optional[Checkpoint]:
        """Get a checkpoint by ID."""
        for ckpt in self._checkpoints:
            if ckpt.id == checkpoint_id:
                return ckpt
        return None
    
    # =========================================================================
    # Statistics
    # =========================================================================
    
    def get_stats(self) -> dict:
        """Get execution statistics."""
        return {
            **self._stats,
            "total_nodes": len(self._nodes),
            "completed_nodes": sum(1 for n in self._nodes.values() if n.status == NodeStatus.COMPLETED),
            "failed_nodes": sum(1 for n in self._nodes.values() if n.status == NodeStatus.FAILED),
            "skipped_nodes": sum(1 for n in self._nodes.values() if n.status == NodeStatus.SKIPPED),
            "checkpoints": len(self._checkpoints),
        }
    
    def get_graph_summary(self) -> dict:
        """Get a summary of the graph structure."""
        return {
            "nodes": {
                node_id: {
                    "name": node.name,
                    "agent_type": node.agent_type,
                    "status": node.status.value,
                    "depends_on": node.depends_on,
                }
                for node_id, node in self._nodes.items()
            },
            "edges": [
                {"source": e.source, "target": e.target, "type": e.edge_type.value}
                for e in self._edges
            ],
        }


# =============================================================================
# Pre-built Engagement Graphs
# =============================================================================


def build_standard_engagement(
    orchestrator: GraphOrchestrator,
    target_name: str = "",
    use_docker: bool = True,
    use_research: bool = False,
) -> GraphOrchestrator:
    """Build a standard security engagement graph.
    
    Graph:
        recon ──▶ static_analysis ──▶ exploit_dev ──▶ docker_launch ──▶ dynamic_test ──▶ validation ──▶ fp_review ──▶ reporting
    """
    
    # Phase 1: Reconnaissance
    orchestrator.add_node(
        "recon",
        "Reconnaissance",
        "research",
        "Discover attack surface and map endpoints",
    )
    
    # Phase 2: Static Analysis
    orchestrator.add_node(
        "static_analysis",
        "Static Code Analysis",
        "language",
        "Analyze source code for vulnerability patterns",
    )
    
    # Phase 2b: Knowledge-base matching + instant local ML scoring
    orchestrator.add_node(
        "kb_matching",
        "Knowledge Base Matching",
        "research",
        "CVE database matches + instant local ML assessment",
    )

    # Phase 2c (optional): Autonomous internet research
    if use_research:
        orchestrator.add_node(
            "web_research",
            "Autonomous Web Research",
            "research",
            "Internet research: NVD advisories + public PoC hunting",
        )

    # Phase 3: Exploit Development
    orchestrator.add_node(
        "exploit_dev",
        "Exploit Development",
        "exploit_chains",
        "Develop exploits for found vulnerabilities",
    )
    
    # Phase 4: Docker Launch (conditional on use_docker)
    if use_docker:
        orchestrator.add_node(
            "docker_launch",
            "Docker Target Launch",
            "runtime",
            "Launch target application in Docker",
        )
        
        # Phase 5: Dynamic Testing
        orchestrator.add_node(
            "dynamic_test",
            "Dynamic Exploitation",
            "testing",
            "Test exploits against live target",
        )
        
        # Phase 6: Validation
        orchestrator.add_node(
            "validation",
            "Validation",
            "validation",
            "Validate confirmed vulnerabilities",
        )
        
        # Phase 6b: Independent false-positive review (reporter draft ->
        # FP confirmor debate -> verdicts forwarded back to the reporter)
        orchestrator.add_node(
            "fp_review",
            "False-Positive Review",
            "validation",
            "Independent adversarial FP confirmation and severity re-analysis",
        )
        
        # Edges
        orchestrator.add_edge("recon", "static_analysis")
        orchestrator.add_edge("static_analysis", "kb_matching")
        if use_research:
            orchestrator.add_edge("kb_matching", "web_research")
            orchestrator.add_edge("web_research", "exploit_dev")
        else:
            orchestrator.add_edge("kb_matching", "exploit_dev")
        orchestrator.add_edge("exploit_dev", "docker_launch")
        orchestrator.add_edge("docker_launch", "dynamic_test")
        orchestrator.add_edge("dynamic_test", "validation")
        orchestrator.add_edge("validation", "fp_review")
    else:
        # Without Docker: skip dynamic testing, but keep the independent
        # review + exploit-to-confirmation phase — static leads are exactly
        # what confirmation harnesses prove or dismiss.
        orchestrator.add_node(
            "fp_review",
            "False-Positive Review",
            "validation",
            "Independent adversarial FP confirmation and severity re-analysis",
        )
        orchestrator.add_edge("recon", "static_analysis")
        orchestrator.add_edge("static_analysis", "kb_matching")
        if use_research:
            orchestrator.add_edge("kb_matching", "web_research")
            orchestrator.add_edge("web_research", "exploit_dev")
        else:
            orchestrator.add_edge("kb_matching", "exploit_dev")
        orchestrator.add_edge("exploit_dev", "fp_review")
    
    # Phase 7: Reporting (always runs)
    orchestrator.add_node(
        "reporting",
        "Report Generation",
        "report",
        "Generate comprehensive security report",
    )
    
    orchestrator.add_edge("fp_review", "reporting")
    
    return orchestrator


def build_quick_scan(
    orchestrator: GraphOrchestrator,
) -> GraphOrchestrator:
    """Build a quick scan graph (static analysis only, no Docker).
    
    Graph:
        static_analysis ──▶ reporting
    """
    orchestrator.add_node(
        "static_analysis",
        "Quick Static Analysis",
        "language",
        "Fast pattern-based vulnerability scan",
    )
    
    orchestrator.add_node(
        "reporting",
        "Quick Report",
        "report",
        "Generate quick scan report",
    )
    
    orchestrator.add_edge("static_analysis", "reporting")
    
    return orchestrator


def build_deep_scan(
    orchestrator: GraphOrchestrator,
    target_name: str = "",
    use_docker: bool = True,
    use_research: bool = False,
) -> GraphOrchestrator:
    """Build a deep scan graph with zero-day synthesis.

    With Docker (default):
        recon ──▶ static_analysis ──▶ kb_matching ──▶ [web_research] ──▶ exploit_dev
              ──▶ zeroday_synthesis ──▶ docker_launch ──▶ dynamic_test ──▶ validation
              ──▶ fp_review ──▶ reporting

    Without Docker (use_docker=False) the container phases are skipped —
    zero-day synthesis feeds straight into FP review, mirroring the
    standard engagement's no-Docker wiring.
    """

    orchestrator.add_node("recon", "Deep Reconnaissance", "research", "Comprehensive attack surface mapping")
    orchestrator.add_node("static_analysis", "Deep Static Analysis", "language", "Thorough code analysis")
    orchestrator.add_node("kb_matching", "Knowledge Base Matching", "research", "Match against 454K+ CVEs")
    orchestrator.add_node("exploit_dev", "Exploit Development", "exploit_chains", "Develop exploits")
    orchestrator.add_node("zeroday_synthesis", "Zero-Day Synthesis", "exploit_chains", "Synthesize novel exploits from similar CVEs")
    orchestrator.add_node(
        "fp_review",
        "False-Positive Review",
        "validation",
        "Independent adversarial FP confirmation and severity re-analysis",
    )
    orchestrator.add_node("reporting", "Deep Report", "report", "Comprehensive report with all findings")

    # Linear pipeline
    nodes = ["recon", "static_analysis", "kb_matching"]
    if use_research:
        orchestrator.add_node(
            "web_research",
            "Autonomous Web Research",
            "research",
            "Internet research: NVD advisories + public PoC hunting",
        )
        nodes.append("web_research")
    nodes += ["exploit_dev", "zeroday_synthesis"]
    if use_docker:
        orchestrator.add_node("docker_launch", "Docker Launch", "runtime", "Launch target in Docker")
        orchestrator.add_node("dynamic_test", "Dynamic Testing", "testing", "Test all exploits against live target")
        orchestrator.add_node("validation", "Validation", "validation", "Confirm vulnerabilities with evidence")
        nodes += ["docker_launch", "dynamic_test", "validation"]
    nodes += ["fp_review", "reporting"]

    for i in range(len(nodes) - 1):
        orchestrator.add_edge(nodes[i], nodes[i + 1])

    return orchestrator