"""VOS God Mode - Integration Layer.

Ties together all 4 advanced subsystems:
1. Multi-Agent Orchestration (GraphOrchestrator)
2. RL Decision Making (RLDecisionEngine)
3. Knowledge Graph (KnowledgeGraph)
4. Behavioral ML (BehavioralAnalyzer)

Usage:
    from vos.god_mode import VOSEngine
    
    engine = VOSEngine()
    engine.initialize()
    
    # Run full engagement
    result = await engine.run_engagement("/path/to/target", "juice-shop")
"""

import asyncio
import json
import logging
import re
import urllib.parse
from collections import Counter
from dataclasses import asdict, dataclass, field, fields as dataclass_fields
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from vos.orchestrator.graph_orchestrator import (
    GraphOrchestrator,
    OrchestratorState,
    build_standard_engagement,
    build_deep_scan,
    build_quick_scan,
)
from vos.rl.decision_engine import RLDecisionEngine, EngagementState, Action
from vos.knowledge.knowledge_graph import KnowledgeGraph
from vos.ml.behavioral_analyzer import BehavioralAnalyzer, EndpointProfile

logger = logging.getLogger(__name__)


@dataclass
class GodModeConfig:
    """Configuration for VOS God Mode."""
    kb_path: str = "/home/theimpacteye/Desktop/VOS/knowledge_base/output/vulnerability_kb.db"
    rl_model_path: Optional[str] = None
    max_concurrent_agents: int = 3
    use_docker: bool = True
    contamination: float = 0.1
    enable_rl: bool = True
    enable_kg: bool = True
    enable_ml: bool = True
    # Autonomous internet research phase (NVD + public PoC hunting).
    enable_research: bool = False
    # Zero-day synthesis. None = follow the scan type (deep scans synthesize,
    # standard/quick do not — the historical CLI semantics). An explicit
    # True/False (console guided setup) always wins, in both directions.
    enable_zero_day: Optional[bool] = None
    # Total per-engagement research budget in seconds (split across findings).
    research_timeout: float = 150.0


@dataclass
class EngagementResult:
    """Result from a full engagement."""
    success: bool
    state: Optional[OrchestratorState] = None
    rl_stats: dict = field(default_factory=dict)
    kg_stats: dict = field(default_factory=dict)
    ml_stats: dict = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


def _slugify(text: Any, fallback: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", str(text or "").lower()).strip("-")[:60]
    return slug or fallback


def select_graph_kind(scan_type: str, config: "GodModeConfig") -> str:
    """Decide which engagement graph a (scan_type, config) pair selects.

    Returns ``quick`` / ``deep`` / ``standard``. Zero-day selection: an
    explicit ``config.enable_zero_day`` (console guided setup) wins in both
    directions; ``None`` follows the scan type — deep scans synthesize
    zero-days, everything else keeps the historical CLI semantics.
    """
    zero_day_on = (
        config.enable_zero_day
        if config.enable_zero_day is not None
        else scan_type == "deep"
    )
    if scan_type == "quick":
        return "quick"
    return "deep" if zero_day_on else "standard"


def _engagement_ecosystem(state: Any) -> str:
    """Domain ecosystem for reasoning/crafting prompts: solana | crypto | generic."""
    recon = (getattr(state, "metadata", None) or {}).get("recon", {}) or {}
    if recon.get("is_solana"):
        return "solana"
    if recon.get("is_crypto"):
        return "crypto"
    return "generic"


def save_zero_day_artifacts(state: Any, poc_dir: Path) -> dict[str, Any]:
    """Persist zero-day exploit artifacts to disk; return their file locations.

    Saves, when present:
      * every CRAFTED zero-day variant as a full technique document
      * an execution record for every TRIED zero-day (status, evidence,
        output preview, and the runner's PoC artifact path)
      * knowledge-base payload variants
    plus an INDEX.md and a machine-readable bundle.json manifest.

    Returns {"directory", "files", "by_variant", "by_execution"} (empty dict
    when there is nothing to save). The reporting phase renders these paths
    into the report so every saved exploit file is discoverable.
    """
    metadata = getattr(state, "metadata", None) or {}
    crafted = metadata.get("zero_day_exploits") or []
    results = metadata.get("zero_day_results") or []
    kb_variants = metadata.get("zeroday") or []
    if not (crafted or results or kb_variants):
        return {}

    investigation = str(getattr(state, "investigation_id", "unknown") or "unknown")
    poc_dir = Path(poc_dir)
    poc_dir.mkdir(parents=True, exist_ok=True)

    files: list[str] = []
    by_variant: dict[str, str] = {}

    # --- Crafted variants: full technique documents -------------------------
    for idx, zd in enumerate(crafted, 1):
        title = str(zd.get("title") or zd.get("technique") or "zero-day")
        slug = _slugify(title, f"variant-{idx}")
        path = poc_dir / f"vos_zeroday_{idx:02d}_{slug}.md"
        doc = [
            f"# VOS Zero-Day Artifact — {title}",
            "",
            f"- **Investigation:** {investigation}",
            f"- **Technique:** {zd.get('technique', '')}",
            f"- **Novelty:** {zd.get('novelty', '')}",
            f"- **Expected result:** {zd.get('expected_result', '')}",
            f"- **Buy-amount variant:** {zd.get('buy_amount_variant')}",
            f"- **Source finding:** {zd.get('finding_id', '')}",
            f"- **Origin:** {zd.get('source', 'ai_zero_day')}",
            f"- **Obfuscation/evasion:** {zd.get('obfuscation') or 'n/a'}",
            "",
            "## Attack scenario",
            "",
        ]
        for step in zd.get("attack_scenario") or []:
            doc.append(f"1. {step}")
        doc += [
            "",
            "---",
            "",
            "*Crafted by VOS zero-day synthesis. Saved exploit artifact — see "
            "INDEX.md in this directory for execution status.*",
            "",
        ]
        path.write_text("\n".join(doc), encoding="utf-8")
        files.append(str(path))
        by_variant[str(idx)] = str(path)

    # --- Execution records ---------------------------------------------------
    by_execution: list[dict] = []
    for idx, zr in enumerate(results, 1):
        label = str(zr.get("test_filename") or zr.get("technique") or f"execution-{idx}")
        slug = _slugify(label, f"execution-{idx}")
        path = poc_dir / f"vos_zeroday_exec_{idx:02d}_{slug}.md"
        status = (
            "CONFIRMED (working — demonstrated impact)"
            if zr.get("confirmed")
            else str(zr.get("status") or "unconfirmed")
        )
        doc = [
            f"# VOS Zero-Day Execution Record — {label}",
            "",
            f"- **Investigation:** {investigation}",
            f"- **Technique:** {zr.get('technique', '')}",
            f"- **Buy amount:** {zr.get('buy_amount')}",
            f"- **Result:** {status}",
            f"- **Exit code:** {zr.get('exit_code')}",
            f"- **Duration (s):** {zr.get('duration_seconds')}",
            f"- **Test command:** `{zr.get('test_command', '')}`",
            f"- **Runner PoC artifact:** {zr.get('poc_artifact') or 'n/a'}",
            "",
            "## Evidence",
            "",
        ]
        for ev in zr.get("evidence") or []:
            doc.append(f"- {ev}")
        if zr.get("poc_evidence"):
            doc += [
                "",
                "## PoC evidence",
                "",
                "```json",
                json.dumps(zr["poc_evidence"], indent=1, default=str)[:2000],
                "```",
            ]
        if zr.get("output_preview"):
            doc += ["", "## Output preview", "", "```", str(zr["output_preview"])[:2000], "```"]
        if zr.get("error"):
            doc += ["", f"**Error:** {zr['error']}"]
        doc.append("")
        path.write_text("\n".join(doc), encoding="utf-8")
        files.append(str(path))
        by_execution.append({
            "label": label,
            "status": status,
            "file": str(path),
            "poc_artifact": zr.get("poc_artifact", ""),
        })

    # --- Knowledge-base payload variants -------------------------------------
    if kb_variants:
        path = poc_dir / "vos_zeroday_kb_variants.md"
        doc = ["# VOS Zero-Day KB Payload Variants", ""]
        for entry in kb_variants:
            doc.append(f"## {entry.get('vuln_id')} ({entry.get('finding_id')})")
            doc.append("")
            for payload in entry.get("variants") or []:
                doc.append(f"- `{payload}`")
            doc.append("")
        path.write_text("\n".join(doc), encoding="utf-8")
        files.append(str(path))

    # --- Manifests -------------------------------------------------------------
    index_lines = [
        "# VOS Zero-Day Artifact Bundle",
        "",
        f"- **Investigation:** {investigation}",
        f"- **Directory:** {poc_dir}",
        "",
        "## Saved exploit files",
        "",
    ]
    for f in files:
        index_lines.append(f"- `{f}`")
    index_lines += ["", "## Executions", ""]
    for ex in by_execution:
        poc = f" (PoC artifact: `{ex['poc_artifact']}`)" if ex["poc_artifact"] else ""
        index_lines.append(f"- {ex['label']}: **{ex['status']}** — `{ex['file']}`{poc}")
    index_path = poc_dir / "INDEX.md"
    index_path.write_text("\n".join(index_lines) + "\n", encoding="utf-8")
    files.append(str(index_path))

    bundle = {
        "investigation": investigation,
        "directory": str(poc_dir),
        "crafted": crafted,
        "executions": results,
        "kb_variants": kb_variants,
        "files": files,
        "by_variant": by_variant,
        "by_execution": by_execution,
    }
    bundle_path = poc_dir / "bundle.json"
    bundle_path.write_text(
        json.dumps(bundle, indent=2, default=str), encoding="utf-8"
    )
    files.append(str(bundle_path))

    return {
        "directory": str(poc_dir),
        "files": files,
        "by_variant": by_variant,
        "by_execution": by_execution,
    }


class VOSEngine:
    """VOS God Mode engine - integrates all advanced subsystems."""
    
    def __init__(self, config: Optional[GodModeConfig] = None):
        self.config = config or GodModeConfig()
        
        # Subsystems
        self.orchestrator: Optional[GraphOrchestrator] = None
        self.rl_engine: Optional[RLDecisionEngine] = None
        self.knowledge_graph: Optional[KnowledgeGraph] = None
        self.behavioral_analyzer: Optional[BehavioralAnalyzer] = None
        
        # Lazily created helpers
        self._docker_manager = None
        # Per-run override for post-assessment repo deletion (CLI flags).
        # None = follow config `cleanup.delete_repo_after_assessment`.
        self.delete_repo_override: Optional[bool] = None
        self._tool_registry = None
        self._tool_executor = None
        self._cve_db = None
        self._knowledge_manager = None
        
        # State
        self._initialized = False
        self._last_scan_type: str = "standard"
        # Listeners registered by the console (or other UIs) for live phase
        # output; attached to every fresh orchestrator in run_engagement.
        self._node_listeners: list = []

    def add_console_listener(self, listener):
        """Register a node listener for live phase output on future runs."""
        self._node_listeners.append(listener)
        orchestrator = getattr(self, "orchestrator", None)
        if orchestrator is not None:
            orchestrator.add_node_listener(listener)
    
    def initialize(self):
        """Initialize all subsystems."""
        logger.info("[GOD MODE] Initializing VOS God Mode engine...")
        
        # 1. Initialize Orchestrator
        self.orchestrator = GraphOrchestrator(
            max_concurrent=self.config.max_concurrent_agents,
        )
        logger.info("[GOD MODE] ✅ GraphOrchestrator initialized")
        
        # 2. Initialize RL Engine
        if self.config.enable_rl:
            self.rl_engine = RLDecisionEngine(
                model_path=Path(self.config.rl_model_path) if self.config.rl_model_path else None,
            )
            logger.info("[GOD MODE] ✅ RL Decision Engine initialized")
        
        # 3. Initialize Knowledge Graph
        if self.config.enable_kg:
            self.knowledge_graph = KnowledgeGraph(self.config.kb_path)
            logger.info("[GOD MODE] Building knowledge graph (this may take a minute)...")
            self.knowledge_graph.build(max_cves=10000)  # Limit for memory
            logger.info("[GOD MODE] ✅ Knowledge Graph built")
        
        # 4. Initialize Behavioral Analyzer
        if self.config.enable_ml:
            self.behavioral_analyzer = BehavioralAnalyzer(
                contamination=self.config.contamination,
            )
            logger.info("[GOD MODE] ✅ Behavioral Analyzer initialized")
        
        self._initialized = True
        logger.info("[GOD MODE] ✅ All subsystems initialized")
    
    # =========================================================================
    # Lazy helpers
    # =========================================================================
    
    def _get_docker_manager(self):
        if self._docker_manager is None:
            from vos.tools.registry import ToolRegistry
            from vos.tools.executor import ToolExecutor
            from vos.agents.docker_target import DockerTargetManager
            
            self._tool_registry = ToolRegistry()
            self._tool_registry.discover_tools()
            self._tool_executor = ToolExecutor(self._tool_registry)
            self._docker_manager = DockerTargetManager(self._tool_executor, self._tool_registry)
        return self._docker_manager
    
    def _get_cve_db(self):
        if self._cve_db is None:
            try:
                from vos.knowledge.cve_database import CVEDatabase
                self._cve_db = CVEDatabase(Path(self.config.kb_path))
            except Exception as e:
                logger.warning(f"[GOD MODE] CVE database unavailable: {e}")
        return self._cve_db
    
    def _get_knowledge_manager(self):
        if self._knowledge_manager is None:
            try:
                from vos.knowledge.manager import VulnerabilityKnowledgeManager
                self._knowledge_manager = VulnerabilityKnowledgeManager()
            except Exception as e:
                logger.warning(f"[GOD MODE] Knowledge manager unavailable: {e}")
        return self._knowledge_manager
    
    def _cleanup_target(self, state: Optional[OrchestratorState]):
        """Stop the Docker target (if VOS launched one) and delete the
        assessed repository when post-assessment cleanup is enabled."""
        self._cleanup_container(state)
        self._cleanup_repo(state)

    def _cleanup_container(self, state: Optional[OrchestratorState]):
        if not state or not state.docker_target:
            return
        container_name = state.docker_target.get("container_name")
        if not container_name or container_name == "external":
            return
        try:
            if self._docker_manager is None:
                self._get_docker_manager()
            self._docker_manager.stop_target(container_name)
            state.docker_target["status"] = "stopped"
            logger.info(f"[GOD MODE] Stopped target container {container_name}")
        except Exception as e:
            logger.warning(f"[GOD MODE] Failed to stop {container_name}: {e}")

    def _cleanup_repo(self, state: Optional[OrchestratorState]):
        """Post-assessment repo deletion — VOS-managed clones only.

        Enabled via config `cleanup.delete_repo_after_assessment` or a
        per-run override (`engine.delete_repo_override`, set by the CLI's
        --delete-repo/--keep-repo flags). NEVER deletes anything outside
        ~/.vos/repositories — user-provided checkouts are untouched.
        Runs after the reporting phase, so reports/evidence survive.
        """
        try:
            if state is None or not getattr(state, "target_path", None):
                return
            override = getattr(self, "delete_repo_override", None)
            if override is None:
                from vos.config import get_config
                enabled = bool(
                    get_config().get("cleanup.delete_repo_after_assessment", False)
                )
            else:
                enabled = bool(override)
            if not enabled:
                return
            import shutil
            target = Path(str(state.target_path)).resolve()
            managed_root = (Path.home() / ".vos" / "repositories").resolve()
            if not target.is_dir() or managed_root not in target.parents:
                logger.info(
                    f"[GOD MODE] Repo cleanup skipped (not VOS-managed): {target}"
                )
                return
            shutil.rmtree(target)
            logger.info(f"[GOD MODE] Deleted assessment repo: {target}")
        except Exception as e:
            logger.warning(f"[GOD MODE] Repo cleanup failed: {e}")
    
    # =========================================================================
    # Engagement
    # =========================================================================
    
    async def run_engagement(
        self,
        target_path: str,
        target_name: str = "",
        target_url: str = "",
        scan_type: str = "standard",
    ) -> EngagementResult:
        """Run a full security engagement.
        
        Args:
            target_path: Path to target repository
            target_name: Name of target (e.g., 'juice-shop')
            target_url: URL of running target
            scan_type: 'quick', 'standard', or 'deep'
        """
        if not self._initialized:
            return EngagementResult(success=False, errors=["Engine not initialized"])
        
        if not target_name:
            target_name = Path(target_path).name
        
        logger.info(f"[GOD MODE] Starting {scan_type} scan for {target_name or target_path}")
        
        # Fresh orchestrator per engagement so repeated runs do not duplicate edges
        self.orchestrator = GraphOrchestrator(
            max_concurrent=self.config.max_concurrent_agents,
        )
        for listener in self._node_listeners:
            self.orchestrator.add_node_listener(listener)
        
        self._last_scan_type = scan_type

        # Build the appropriate graph (selection rules: select_graph_kind)
        graph_kind = select_graph_kind(scan_type, self.config)
        if graph_kind == "quick":
            build_quick_scan(self.orchestrator)
        elif graph_kind == "deep":
            build_deep_scan(
                self.orchestrator,
                target_name,
                use_docker=self.config.use_docker,
                use_research=self.config.enable_research,
            )
        else:
            build_standard_engagement(
                self.orchestrator,
                target_name,
                self.config.use_docker,
                use_research=self.config.enable_research,
            )
        
        # Register handlers
        self._register_handlers()
        
        state: Optional[OrchestratorState] = None
        try:
            state = await self.orchestrator.run(
                target_path=target_path,
                target_name=target_name,
                target_url=target_url,
            )
        except Exception as e:
            logger.error(f"[GOD MODE] Engagement failed: {e}", exc_info=True)
            self._cleanup_target(getattr(self.orchestrator, "_state", None))
            return EngagementResult(success=False, errors=[str(e)])
        finally:
            # Guarantee no leaked target container even if a handler failed
            if state is None:
                state = getattr(self.orchestrator, "_state", None)
            self._cleanup_target(state)
        
        failed_nodes = [
            nid for nid, n in self.orchestrator._nodes.items()
            if n.status.value == "failed"
        ]
        errors = [
            f"{nid}: {self.orchestrator._nodes[nid].error}"
            for nid in failed_nodes
        ]
        
        rl_stats = self.rl_engine.get_stats() if self.rl_engine else {}
        kg_stats = self.knowledge_graph.get_stats() if self.knowledge_graph else {}
        ml_stats = self.behavioral_analyzer.get_stats() if self.behavioral_analyzer else {}
        
        logger.info(
            f"[GOD MODE] Engagement complete: {len(state.static_findings)} static findings, "
            f"{len(state.confirmed_vulnerabilities)} confirmed, "
            f"{len(failed_nodes)} failed nodes"
        )
        
        return EngagementResult(
            success=len(failed_nodes) == 0,
            state=state,
            rl_stats=rl_stats,
            kg_stats=kg_stats,
            ml_stats=ml_stats,
            errors=errors,
        )
    
    # =========================================================================
    # Node handlers (real implementations)
    # =========================================================================
    
    def _register_handlers(self):
        """Register node handlers for the orchestrator."""
        
        async def recon_handler(node, state: OrchestratorState):
            """Discover attack surface: metadata, languages, frameworks, routes."""
            logger.info(f"[HANDLER] Recon: {node.objective}")
            summary: dict[str, Any] = {"status": "completed"}
            try:
                repo_path = Path(state.target_path)
                from vos.repository import RepositoryMetadata, LanguageDetector, FrameworkDetector
                from vos.code_intelligence.route_discovery import RouteDiscovery
                
                metadata = RepositoryMetadata(repo_path).extract()
                languages = LanguageDetector(repo_path).detect()
                frameworks = FrameworkDetector(repo_path).detect()
                routes = RouteDiscovery(repo_path).discover_routes()

                solana_info: dict[str, Any] = {}
                try:
                    from vos.agents.solana_tester import is_solana_target, _program_ids
                    if is_solana_target(repo_path):
                        programs = _program_ids(repo_path)
                        solana_info = {
                            "is_solana": True,
                            "programs": programs,
                        }
                except Exception as sol_exc:
                    logger.warning(f"[HANDLER] Solana recon probe failed: {sol_exc}")

                crypto_info: dict[str, Any] = {}
                try:
                    from vos.agents.crypto_target import detect_crypto_target
                    crypto = detect_crypto_target(repo_path)
                    if crypto.get("is_crypto"):
                        crypto_info = {
                            "is_crypto": True,
                            "family": crypto.get("family", ""),
                            "surfaces": crypto.get("surfaces", []),
                        }
                        logger.info(
                            f"[HANDLER] Crypto target detected "
                            f"(family={crypto.get('family') or '?'}, "
                            f"surfaces={crypto.get('surfaces')})"
                        )
                except Exception as crypto_exc:
                    logger.warning(f"[HANDLER] Crypto recon probe failed: {crypto_exc}")

                summary.update({
                    "target_path": str(repo_path),
                    "files": metadata.get("total_files", 0),
                    "size_bytes": metadata.get("total_size_bytes", 0),
                    "languages": sorted(languages.keys()),
                    "frameworks": [f.get("name", "") for f in frameworks][:5],
                    "routes": len(routes),
                    "endpoints": routes[:200],
                    **solana_info,
                    **crypto_info,
                })
                state.metadata["recon"] = summary
                logger.info(
                    f"[HANDLER] Recon found {summary['files']} files, "
                    f"{summary['routes']} routes, frameworks={summary['frameworks']}"
                )
            except Exception as e:
                logger.error(f"[HANDLER] Recon failed: {e}", exc_info=True)
                summary = {"status": "failed", "error": str(e)}
            state.phase_results["recon"] = summary
            return summary
        
        async def static_analysis_handler(node, state: OrchestratorState):
            """Run real pattern + knowledge-base static analysis."""
            logger.info(f"[HANDLER] Static Analysis: {node.objective}")
            summary: dict[str, Any] = {"status": "completed"}
            try:
                from vos.agents.integrated_tester import IntegratedTestingAgent
                from vos.agents.base import AgentContext
                
                repo_path = str(Path(state.target_path))
                ctx = AgentContext(
                    investigation_id=state.investigation_id,
                    task_id=node.id,
                    repository_path=repo_path,
                )
                agent = IntegratedTestingAgent(
                    agent_id="god-static-analysis",
                    objective=node.objective,
                    context=ctx,
                    target_name=state.target_name or Path(repo_path).name,
                    use_docker=False,
                    repo_path=repo_path,
                )
                agent._static_analysis()

                # Solana / Anchor: run the LLM brain over the highest-risk Rust
                # instruction chunks and ground its output to real lines.
                if state.metadata.get("recon", {}).get("is_solana"):
                    try:
                        from vos.agents.solana_tester import (
                            analyze_rust_with_ai,
                            finding_to_integrated_finding,
                        )

                        existing = [asdict(f) for f in agent.findings]
                        ai_findings, ai_summary = await analyze_rust_with_ai(
                            repo_path,
                            existing_findings=existing,
                            max_chunks=4,
                            timeout=45.0,
                        )
                        for item in ai_findings:
                            agent.findings.append(finding_to_integrated_finding(item))
                        summary["ai_analysis"] = ai_summary
                        logger.info(
                            f"[HANDLER] Solana AI brain analyzed "
                            f"{ai_summary.get('chunks_analyzed', 0)}/"
                            f"{ai_summary.get('attempted', 0)} chunks, "
                            f"added {len(ai_findings)} findings"
                        )
                    except Exception as ai_exc:
                        logger.warning(f"[HANDLER] Solana AI analysis failed: {ai_exc}")
                        summary["ai_analysis"] = {"error": str(ai_exc)}
                else:
                    # Generic LLM chunk brain (any stack): multi-line data
                    # flow that single-line patterns cannot see. Every
                    # finding is grounding-verified against real file
                    # content and stays STATIC_ONLY like every other lead —
                    # nothing here is ever "confirmed".
                    try:
                        from vos.agents.ai_chunk_analyzer import analyze_generic
                        from vos.agents.solana_tester import finding_to_integrated_finding

                        ai_findings, ai_summary = await analyze_generic(
                            repo_path,
                            max_files=3,
                            timeout=90.0,
                        )
                        for item in ai_findings:
                            agent.findings.append(finding_to_integrated_finding(item))
                        summary["ai_chunk_analysis"] = ai_summary
                        logger.info(
                            f"[HANDLER] AI chunk analysis: "
                            f"{ai_summary.get('findings', 0)} grounded findings "
                            f"({ai_summary.get('dropped_ungrounded', 0)} ungrounded dropped)"
                        )
                    except Exception as ai_exc:
                        logger.warning(f"[HANDLER] AI chunk analysis failed: {ai_exc}")
                        summary["ai_chunk_analysis"] = {"error": str(ai_exc)}

                agent._generate_exploits()
                
                findings = []
                for finding in agent.findings:
                    item = asdict(finding)
                    item["status"] = finding.status.value
                    findings.append(item)
                
                state.static_findings = findings
                by_type = dict(Counter(f.get("vuln_id", "unknown") for f in findings))
                summary.update({
                    "total": len(findings),
                    "by_type": by_type,
                })
                logger.info(f"[HANDLER] Static analysis found {len(findings)} findings: {by_type}")
            except Exception as e:
                logger.error(f"[HANDLER] Static analysis failed: {e}", exc_info=True)
                summary = {"status": "failed", "error": str(e)}
            state.phase_results["static_analysis"] = summary
            return summary
        
        async def kb_matching_handler(node, state: OrchestratorState):
            """Enrich findings with CVE database + knowledge graph matches."""
            logger.info(f"[HANDLER] KB Matching: {node.objective}")
            summary: dict[str, Any] = {"status": "completed"}
            try:
                km = self._get_knowledge_manager()
                cve_db = self._get_cve_db()
                cache: dict[str, dict] = {}

                # Local ML fast path: instant type/severity/exploitability
                # scoring from the trained knowledge-base models (no LLM).
                ml_score_fn = None
                try:
                    from vos.knowledge.ml_scorer import models_available, score_finding
                    if models_available():
                        ml_score_fn = score_finding
                except Exception as ml_exc:
                    logger.debug(f"[HANDLER] ML scorer unavailable: {ml_exc}")
                ml_scored = 0

                for finding in state.static_findings:
                    vuln_id = finding.get("vuln_id", "")
                    kb_query = finding.get("kb_query") or vuln_id.replace("_", " ")
                    cache_key = f"{vuln_id}|{kb_query}|{finding.get('cwe', '')}"
                    if cache_key not in cache:
                        kb_match = None
                        if km:
                            kb_vuln = km.get_vulnerability(vuln_id)
                            if kb_vuln is None:
                                try:
                                    kb_hits = km.search_vulnerabilities(kb_query)
                                    kb_vuln = kb_hits[0] if kb_hits else None
                                except Exception as kb_exc:
                                    logger.debug(f"[HANDLER] KB search failed for {kb_query}: {kb_exc}")
                            if kb_vuln:
                                kb_match = {
                                    "id": kb_vuln.id,
                                    "name": kb_vuln.name,
                                    "cwe": kb_vuln.cwe,
                                }
                        cve_ids: list[str] = []
                        if cve_db:
                            queries = [kb_query]
                            if finding.get("is_solana") or "solana" in (finding.get("tags") or []):
                                queries.append("solana")
                            for query in queries:
                                try:
                                    cves = cve_db.search_cves(query, limit=3)
                                    for cve in cves:
                                        if cve.cve_id not in cve_ids:
                                            cve_ids.append(cve.cve_id)
                                except Exception as e:
                                    logger.debug(f"[HANDLER] CVE search failed for {query}: {e}")
                        cache[cache_key] = {"kb": kb_match, "cves": cve_ids[:5]}
                    cached = cache[cache_key]
                    finding["kb_match"] = cached["kb"]
                    finding["related_cves"] = cached["cves"]
                    if self.knowledge_graph and cached["cves"]:
                        try:
                            similar = self.knowledge_graph.find_similar_cves(
                                cached["cves"][0], limit=3
                            )
                            finding["similar_cves"] = [n.id for n in similar]
                        except Exception:
                            pass
                    if ml_score_fn:
                        try:
                            assessment = ml_score_fn(finding)
                            if assessment:
                                finding["ml_assessment"] = assessment
                                ml_scored += 1
                        except Exception as ml_exc:
                            logger.debug(f"[HANDLER] ML scoring failed: {ml_exc}")

                # Supply chain: parse dependency manifests (Cargo.toml,
                # requirements.txt, package.json, go.mod) and match against
                # the KB's structured product/vendor fields — high-precision
                # matcher; prose-only description mentions are not reported.
                dep_summary: dict[str, Any] = {}
                deps: list = []
                try:
                    from vos.knowledge.dependency_matcher import (
                        match_dependencies,
                        parse_dependencies,
                    )
                    deps = parse_dependencies(Path(state.target_path))
                    dep_findings = match_dependencies(deps, cve_db)
                    state.static_findings.extend(dep_findings)
                    dep_summary = {
                        "dependencies_parsed": len(deps),
                        "dependency_cve_matches": len(dep_findings),
                    }
                except Exception as dep_exc:
                    logger.debug(f"[HANDLER] Dependency matching failed: {dep_exc}")

                # Supply chain (OSV.dev): exact locked versions from lock files
                # (Cargo.lock, requirements.txt, go.mod, package-lock.json)
                # queried against the OSV advisory API — aggregates RustSec,
                # GHSA, PYSEC and Go advisories with exact version ranges.
                # Complements the KB matcher; degrades gracefully offline.
                try:
                    from vos.knowledge.osv_scanner import scan_repository
                    osv_findings, osv_summary = scan_repository(Path(state.target_path))
                    state.static_findings.extend(osv_findings)
                    dep_summary.update({
                        "osv_lock_dependencies": osv_summary.get("lock_dependencies", 0),
                        "osv_advisories": osv_summary.get("osv_advisories", 0),
                        "osv_status": osv_summary.get("status", ""),
                    })
                except Exception as osv_exc:
                    logger.debug(f"[HANDLER] OSV scan failed: {osv_exc}")

                summary.update({
                    "matched_types": len(cache),
                    "cve_matches": sum(len(v["cves"]) for v in cache.values()),
                    "ml_scored": ml_scored,
                    **dep_summary,
                    "details": {k: v["cves"] for k, v in cache.items()},
                })
                logger.info(
                    f"[HANDLER] KB matching: {summary['matched_types']} vuln types, "
                    f"{summary['cve_matches']} CVE references, "
                    f"{ml_scored} findings ML-scored, "
                    f"{dep_summary.get('dependency_cve_matches', 0)} dependency CVE matches "
                    f"({len(deps)} deps parsed)"
                )
            except Exception as e:
                logger.error(f"[HANDLER] KB matching failed: {e}", exc_info=True)
                summary = {"status": "failed", "error": str(e)}
            state.phase_results["kb_matching"] = summary
            return summary
        
        async def web_research_handler(node, state: OrchestratorState):
            """Autonomous internet research: NVD advisories + public PoC hunting."""
            logger.info(f"[HANDLER] Web Research: {node.objective}")
            summary: dict[str, Any] = {"status": "completed"}
            try:
                if not self.config.enable_research:
                    summary["status"] = "skipped"
                    state.phase_results["web_research"] = summary
                    return summary

                from vos.research.web_researcher import WebResearcher

                researcher = WebResearcher(timeout=20.0)
                research: dict[str, Any] = {}
                poc_total = 0
                per_finding_timeout = max(
                    10.0, min(45.0, float(self.config.research_timeout) / 4)
                )
                candidates = [
                    f for f in state.static_findings
                    if f.get("related_cves")
                    or str(f.get("severity", "")).lower() in ("critical", "high")
                ]
                for finding in candidates:
                    fid = str(finding.get("id") or finding.get("vuln_id") or "?")
                    try:
                        bundle = await asyncio.wait_for(
                            researcher.summarize_finding(finding),
                            timeout=per_finding_timeout,
                        )
                    except Exception as res_exc:
                        logger.debug(f"[HANDLER] Research failed for {fid}: {res_exc}")
                        continue
                    if bundle:
                        research[fid] = bundle
                        finding["research"] = bundle
                        poc_total += len(bundle.get("poc_refs") or [])
                state.metadata["research"] = research
                summary.update({
                    "researched": len(research),
                    "poc_refs": poc_total,
                    "candidates": len(candidates),
                })
                logger.info(
                    f"[HANDLER] Web research: {len(research)}/{len(candidates)} "
                    f"findings enriched, {poc_total} PoC references"
                )
            except Exception as e:
                logger.warning(f"[HANDLER] Web research failed: {e}")
                summary = {"status": "failed", "error": str(e)}
            state.phase_results["web_research"] = summary
            return summary
        
        async def exploit_dev_handler(node, state: OrchestratorState):
            """Reason about findings, then prepare exploits + RL strategy pick."""
            logger.info(f"[HANDLER] Exploit Dev: {node.objective}")
            summary: dict[str, Any] = {"status": "completed"}
            try:
                from vos.agents.integrated_tester import generate_exploit_for_vuln

                ecosystem = _engagement_ecosystem(state)

                # --- Deep reasoning: make the engine "think" about each finding
                # before we spend effort building an exploit for it. This is what
                # separates a signature match from a real, testable hypothesis.
                try:
                    from vos.agents.exploit_reasoning import (
                        reason_about_findings,
                        hypotheses_by_finding,
                    )

                    hypotheses, reasoning_summary = await reason_about_findings(
                        state.static_findings,
                        Path(state.target_path),
                        ecosystem=ecosystem,
                    )
                    hyp_index = hypotheses_by_finding(hypotheses)
                    for finding in state.static_findings:
                        hyp = hyp_index.get(finding.get("id"))
                        if hyp:
                            finding["exploit_hypothesis"] = hyp
                    summary["reasoning"] = reasoning_summary
                    logger.info(
                        f"[HANDLER] Exploit reasoning: "
                        f"{reasoning_summary.get('reasoned', 0)}/"
                        f"{reasoning_summary.get('attempted', 0)} findings reasoned, "
                        f"{reasoning_summary.get('exploitable', 0)} exploitable"
                    )
                except Exception as reason_exc:
                    logger.warning(f"[HANDLER] Exploit reasoning failed: {reason_exc}")
                    summary["reasoning"] = {"error": str(reason_exc)}

                # --- Deep thinking: structured four-pass reasoning (hypothesize
                # → evidence → adversarial critique → verdict) with persisted
                # traces and expected-value triage. Skipped on quick scans to
                # keep token spend minimal.
                if self._last_scan_type != "quick":
                    try:
                        from vos.agents.deep_thinker import deep_think_batch

                        traces, dt_summary = await deep_think_batch(
                            state.static_findings,
                            Path(state.target_path),
                            ecosystem=ecosystem,
                        )
                        trace_by_id = {t.get("finding_id"): t for t in traces}
                        for finding in state.static_findings:
                            trace = trace_by_id.get(finding.get("id"))
                            if trace:
                                finding["deep_think"] = trace
                        state.metadata.setdefault("reasoning_traces", []).extend(traces)
                        summary["deep_think"] = dt_summary
                    except Exception as dt_exc:
                        logger.warning(f"[HANDLER] Deep thinking failed: {dt_exc}")
                        summary["deep_think"] = {"error": str(dt_exc)}

                prepared = 0
                for finding in state.static_findings:
                    if not finding.get("exploit_endpoint"):
                        exploit = generate_exploit_for_vuln(
                            finding.get("vuln_id", ""),
                            finding.get("vuln_name", ""),
                            finding.get("vulnerable_code", ""),
                            file_path=finding.get("file_path", ""),
                            function_name=finding.get("function_name", ""),
                        )
                        finding["exploit_method"] = exploit.get("method", "GET")
                        finding["exploit_endpoint"] = exploit.get("endpoint", "/")
                        finding["exploit_payload"] = exploit.get("payload", "")
                        finding["exploit_headers"] = exploit.get("headers", {}) or {}
                    
                    if self.rl_engine:
                        es = EngagementState(
                            vuln_type=finding.get("vuln_id", "unknown"),
                            target_language="javascript",
                            previous_attempts=0,
                        )
                        action, q_values = self.rl_engine.predict_best_action(es)
                        finding["rl_action"] = {
                            "strategy": action.strategy,
                            "payload_variant": action.payload_variant,
                            "q_values": [round(float(q), 4) for q in q_values],
                        }
                    finding["status"] = "test_pending"
                    prepared += 1
                
                summary.update({"prepared": prepared})
                logger.info(f"[HANDLER] Prepared exploits for {prepared} findings")
            except Exception as e:
                logger.error(f"[HANDLER] Exploit development failed: {e}", exc_info=True)
                summary = {"status": "failed", "error": str(e)}
            state.phase_results["exploit_dev"] = summary
            return summary
        
        async def docker_launch_handler(node, state: OrchestratorState):
            """Launch the target application in Docker (or use supplied target_url)."""
            logger.info(f"[HANDLER] Docker Launch: {node.objective}")
            summary: dict[str, Any] = {"status": "completed"}
            try:
                if state.target_url:
                    parsed = urllib.parse.urlparse(state.target_url)
                    host = parsed.hostname or "127.0.0.1"
                    port = parsed.port or (443 if parsed.scheme == "https" else 80)
                    state.docker_target = {
                        "container_id": "",
                        "container_name": "external",
                        "image": "external",
                        "host": host,
                        "port": port,
                        "internal_port": port,
                        "status": "running",
                    }
                    summary.update({
                        "container": "external",
                        "url": state.target_url,
                    })
                elif state.metadata.get("recon", {}).get("is_solana"):
                    # Solana/Anchor targets are exercised by a local
                    # solana-test-validator started by the dynamic handler,
                    # not by a web server container.
                    summary.update({
                        "mode": "solana-localnet",
                        "container": "solana-test-validator",
                        "url": "localnet (spawned per PoC run)",
                    })
                    logger.info("[HANDLER] Solana target: skipping Docker web launch; local validator will be used")
                else:
                    from vos.agents.docker_target import KNOWN_TARGET_IMAGES
                    
                    docker_manager = self._get_docker_manager()
                    target_name = state.target_name or Path(state.target_path).name
                    known = KNOWN_TARGET_IMAGES.get(target_name)
                    if known and not known.get("build_from_source", False):
                        info = await docker_manager.launch_known_target(target_name)
                    else:
                        info = await docker_manager.launch_from_source(
                            repo_path=Path(state.target_path),
                            language="nodejs",
                        )
                    state.docker_target = asdict(info)
                    summary.update({
                        "container": info.container_name,
                        "host": info.host,
                        "port": info.port,
                        "url": f"http://{info.host}:{info.port}",
                    })
                logger.info(f"[HANDLER] Target ready at {summary.get('url')}")
            except Exception as e:
                logger.error(f"[HANDLER] Docker launch failed: {e}", exc_info=True)
                summary = {"status": "failed", "error": str(e)}
                state.docker_target = None
            state.phase_results["docker_launch"] = summary
            return summary
        
        async def dynamic_test_handler(node, state: OrchestratorState):
            """Send real exploit HTTP requests to the live target and analyze responses."""
            logger.info(f"[HANDLER] Dynamic Test: {node.objective}")
            summary: dict[str, Any] = {"status": "completed"}
            try:
                from vos.agents.solana_tester import (
                    is_solana_target,
                    poc_spec_from_finding,
                    run_anchor_poc,
                )

                repo_path = state.target_path
                if is_solana_target(repo_path):
                    artifact_dir = (
                        Path(__file__).resolve().parent.parent
                        / "reports"
                        / "poc"
                        / state.investigation_id
                    )
                    tested = 0
                    confirmed = 0
                    for finding in state.static_findings:
                        spec = poc_spec_from_finding(finding, repo_path)
                        if not spec:
                            if finding.get("status") == "test_pending":
                                finding["status"] = "not_tested"
                                finding["exploitation_evidence"] = [
                                    "No executable Solana PoC generator for this finding type"
                                ]
                            continue
                        finding["status"] = "testing"
                        try:
                            result = await asyncio.to_thread(
                                run_anchor_poc, repo_path, spec, artifact_dir
                            )
                        except Exception as exc:
                            finding["status"] = "error"
                            finding["confidence"] = 0.3
                            finding["exploitation_evidence"] = [
                                f"Solana PoC execution error: {exc}"
                            ]
                            tested += 1
                            continue

                        finding["test_response"] = {
                            "status": result.get("status"),
                            "build_command": result.get("build_command", ""),
                            "command": result.get("command", ""),
                            "test_command": result.get("test_command", ""),
                            "exit_code": result.get("exit_code"),
                            "duration_seconds": result.get("duration_seconds"),
                            "poc_artifact": result.get("artifact", ""),
                            "output_preview": (result.get("output_tail") or "")[-1800:],
                            "poc_evidence": result.get("poc_evidence"),
                        }
                        if result.get("confirmed"):
                            finding["status"] = "confirmed"
                            finding["confidence"] = 0.97
                            evidence_lines = result.get("evidence", [])
                            finding["exploitation_evidence"] = evidence_lines
                            finding["reproduction_steps"] = [
                                f"1. Locate vulnerable code: {finding.get('file_path')}:{finding.get('line_number')}",
                                f"2. Function: {finding.get('function_name', 'unknown')}",
                                f"3. Vulnerable code: {str(finding.get('vulnerable_code', ''))[:160]}",
                                "4. Build programs: anchor build",
                                "5. Start local validator preloaded with BPF programs and run: "
                                + str(result.get("test_command", "")),
                                "6. Observed: " + "; ".join(str(e) for e in evidence_lines[:3]),
                            ]
                            confirmed += 1
                        elif result.get("status") == "error":
                            finding["status"] = "error"
                            finding["confidence"] = 0.3
                            finding["exploitation_evidence"] = [
                                result.get("error") or "Solana PoC execution failed"
                            ]
                        else:
                            finding["status"] = "not_exploitable"
                            finding["confidence"] = 0.2
                            finding["exploitation_evidence"] = result.get("evidence", []) or [
                                "PoC test did not confirm exploitation"
                            ]
                        tested += 1
                        logger.info(
                            f"[HANDLER] Solana PoC {finding.get('vuln_id')} -> {finding['status']}"
                        )

                    # --- Execute the crafted zero-day exploit variants ---
                    zero_day_results: list[dict] = []
                    zd_tested = 0
                    zd_confirmed = 0
                    for spec in state.metadata.get("zero_day_specs", []) or []:
                        zd_label = spec.get("test_filename", "zero-day")
                        logger.info(f"[HANDLER] Executing zero-day variant {zd_label}")
                        try:
                            zd_result = await asyncio.to_thread(
                                run_anchor_poc, repo_path, spec, artifact_dir
                            )
                        except Exception as exc:
                            zd_result = {
                                "status": "error",
                                "error": str(exc),
                                "confirmed": False,
                                "evidence": [],
                            }
                        zero_day_results.append({
                            "test_filename": spec.get("test_filename", ""),
                            "technique": spec.get("technique", ""),
                            "buy_amount": spec.get("buy_amount"),
                            "status": zd_result.get("status"),
                            "confirmed": bool(zd_result.get("confirmed")),
                            "exit_code": zd_result.get("exit_code"),
                            "duration_seconds": zd_result.get("duration_seconds"),
                            "poc_artifact": zd_result.get("artifact", ""),
                            "test_command": zd_result.get("test_command", ""),
                            "output_preview": (zd_result.get("output_tail") or "")[-1200:],
                            "poc_evidence": zd_result.get("poc_evidence"),
                            "evidence": zd_result.get("evidence", []),
                            "error": zd_result.get("error", ""),
                        })
                        zd_tested += 1
                        if zd_result.get("confirmed"):
                            zd_confirmed += 1
                        logger.info(
                            f"[HANDLER] Zero-day {zd_label} -> "
                            f"{'CONFIRMED' if zd_result.get('confirmed') else zd_result.get('status')}"
                        )
                    state.metadata["zero_day_results"] = zero_day_results

                    state.dynamic_findings = [
                        f for f in state.static_findings
                        if f.get("status") in ("confirmed", "not_exploitable", "error")
                    ]
                    summary.update({
                        "mode": "solana-localnet",
                        "tested": tested,
                        "confirmed": confirmed,
                        "zero_day_tested": zd_tested,
                        "zero_day_confirmed": zd_confirmed,
                        "not_exploitable": sum(
                            1 for f in state.dynamic_findings if f.get("status") == "not_exploitable"
                        ),
                        "errors": sum(
                            1 for f in state.dynamic_findings if f.get("status") == "error"
                        ),
                    })
                    logger.info(
                        f"[HANDLER] Solana dynamic test: {tested} tested, {confirmed} confirmed"
                    )
                    state.phase_results["dynamic_test"] = summary
                    return summary

                if not state.docker_target:
                    summary = {"status": "skipped", "reason": "no live target available"}
                    state.phase_results["dynamic_test"] = summary
                    return summary
                
                from vos.agents.docker_target import DockerTargetInfo
                from vos.agents.integrated_tester import generate_exploit_for_vuln
                
                allowed = {f.name for f in dataclass_fields(DockerTargetInfo)}
                target = DockerTargetInfo(**{
                    k: v for k, v in state.docker_target.items() if k in allowed
                })
                docker_manager = self._get_docker_manager()
                
                exploit_cache: dict[tuple, dict] = {}
                
                def run_curl(vuln_id: str, method: str, endpoint: str, payload: str, headers: dict) -> dict:
                    key = (
                        vuln_id,
                        (method or "GET").upper(),
                        endpoint,
                        payload or "",
                        json.dumps(headers or {}, sort_keys=True),
                    )
                    if key not in exploit_cache:
                        exploit_cache[key] = docker_manager.execute_curl_exploit(
                            target=target,
                            vuln_id=vuln_id,
                            payload=payload,
                            method=method,
                            path=endpoint,
                            extra_headers=headers or {},
                        )
                    return exploit_cache[key]
                
                tested = 0
                confirmed = 0
                for finding in state.static_findings:
                    if not finding.get("exploit_endpoint"):
                        finding["status"] = "not_tested"
                        continue
                    vuln_id = finding.get("vuln_id", "")
                    finding["status"] = "testing"
                    try:
                        response = run_curl(
                            vuln_id,
                            finding.get("exploit_method", "GET"),
                            finding.get("exploit_endpoint", "/"),
                            finding.get("exploit_payload", ""),
                            finding.get("exploit_headers", {}) or {},
                        )
                        finding["test_response"] = {
                            "status_code": response.get("status_code", 0),
                            "body_preview": response.get("body", "")[:500],
                            "url": response.get("url", ""),
                            "elapsed_ms": response.get("elapsed_ms", 0),
                        }
                        analysis = response.get("analysis", {})
                        if analysis.get("exploited"):
                            finding["status"] = "confirmed"
                            finding["confidence"] = analysis.get("confidence", 0.5)
                            finding["exploitation_evidence"] = analysis.get("evidence", [])
                        else:
                            # Try alternative exploits from the vulnerability template
                            exploit_config = generate_exploit_for_vuln(
                                vuln_id,
                                finding.get("vuln_name", ""),
                                finding.get("vulnerable_code", ""),
                                file_path=finding.get("file_path", ""),
                                function_name=finding.get("function_name", ""),
                            )
                            confirmed_via_alt = False
                            for alt in exploit_config.get("alt_exploits", []):
                                alt_response = run_curl(
                                    vuln_id,
                                    alt.get("method", "GET"),
                                    alt.get("endpoint", "/"),
                                    alt.get("payload", ""),
                                    alt.get("headers", {}) or {},
                                )
                                alt_analysis = alt_response.get("analysis", {})
                                if alt_analysis.get("exploited"):
                                    finding["status"] = "confirmed"
                                    finding["confidence"] = alt_analysis.get("confidence", 0.5)
                                    finding["exploitation_evidence"] = alt_analysis.get("evidence", [])
                                    finding["exploit_endpoint"] = alt.get("endpoint", "")
                                    finding["exploit_method"] = alt.get("method", "")
                                    finding["exploit_payload"] = alt.get("payload", "")
                                    finding["test_response"] = {
                                        "status_code": alt_response.get("status_code", 0),
                                        "body_preview": alt_response.get("body", "")[:500],
                                        "url": alt_response.get("url", ""),
                                        "elapsed_ms": alt_response.get("elapsed_ms", 0),
                                    }
                                    confirmed_via_alt = True
                                    break
                            if not confirmed_via_alt:
                                finding["status"] = "not_exploitable"
                                finding["confidence"] = 0.2
                                finding["exploitation_evidence"] = [
                                    "No exploitation indicators found in response"
                                ]
                        if finding["status"] == "confirmed":
                            confirmed += 1
                        tested += 1
                    except Exception as e:
                        finding["status"] = "error"
                        finding["exploitation_evidence"] = [f"Error: {e}"]
                        logger.error(f"[HANDLER] Dynamic test error for {vuln_id}: {e}")
                
                state.dynamic_findings = state.static_findings
                
                # Behavioral ML: profile real responses and flag anomalies
                if self.behavioral_analyzer and state.dynamic_findings:
                    try:
                        from vos.ml.behavioral_analyzer import BehavioralProfiler
                        profiler = BehavioralProfiler()
                        by_path: dict[str, list[dict]] = {}
                        for finding in state.dynamic_findings:
                            resp = finding.get("test_response") or {}
                            path = finding.get("exploit_endpoint") or "/"
                            by_path.setdefault(path, []).append({
                                "status_code": resp.get("status_code", 0),
                                "body": resp.get("body_preview", ""),
                                "elapsed_ms": resp.get("elapsed_ms", 0) or 0,
                                "params": {},
                            })
                        profiles = [
                            profiler.profile_endpoint(path, responses)
                            for path, responses in by_path.items()
                        ]
                        if profiles:
                            self.behavioral_analyzer.detector.fit(profiles)
                            self.behavioral_analyzer.baseline_built = True
                            anomalies = {}
                            for prof in profiles:
                                report = self.behavioral_analyzer.analyze_endpoint(prof)
                                anomalies[prof.path] = {
                                    "score": round(float(report.anomaly_score), 4),
                                    "is_anomaly": report.is_anomaly,
                                    "severity": report.severity,
                                    "reasons": report.reasons[:3],
                                }
                            for finding in state.dynamic_findings:
                                finding["behavioral_anomaly"] = anomalies.get(
                                    finding.get("exploit_endpoint") or "/"
                                )
                    except Exception as e:
                        logger.warning(f"[HANDLER] Behavioral analysis failed: {e}")
                
                summary.update({
                    "tested": tested,
                    "confirmed": confirmed,
                    "not_exploitable": sum(
                        1 for f in state.dynamic_findings if f.get("status") == "not_exploitable"
                    ),
                })
                logger.info(
                    f"[HANDLER] Dynamic test: {tested} tested, {confirmed} confirmed"
                )
            except Exception as e:
                logger.error(f"[HANDLER] Dynamic test failed: {e}", exc_info=True)
                summary = {"status": "failed", "error": str(e)}
            state.phase_results["dynamic_test"] = summary
            return summary
        
        async def validation_handler(node, state: OrchestratorState):
            """Accept only dynamically-confirmed findings and build full evidence payloads."""
            logger.info(f"[HANDLER] Validation: {node.objective}")
            summary: dict[str, Any] = {"status": "completed"}
            try:
                confirmed: list[dict] = []
                for finding in state.static_findings:
                    status = finding.get("status")
                    if status == "confirmed":
                        resp = finding.get("test_response") or {}
                        entry = {
                            "id": finding.get("id"),
                            "vuln_id": finding.get("vuln_id"),
                            "vuln_name": finding.get("vuln_name"),
                            "category": finding.get("category"),
                            "severity": finding.get("severity"),
                            "cwe": finding.get("cwe"),
                            "file_path": finding.get("file_path"),
                            "line_number": finding.get("line_number"),
                            "function_name": finding.get("function_name"),
                            "vulnerable_code": finding.get("vulnerable_code"),
                            "full_function": finding.get("full_function"),
                            "why_vulnerable": finding.get("why_vulnerable"),
                            "security_impact": finding.get("security_impact"),
                            "exploitation_evidence": finding.get("exploitation_evidence", []),
                            "confidence": finding.get("confidence", 0.0),
                            "exploit": {
                                "method": finding.get("exploit_method"),
                                "endpoint": finding.get("exploit_endpoint"),
                                "payload": finding.get("exploit_payload"),
                                "headers": finding.get("exploit_headers"),
                                "runner": finding.get("exploit_runner", ""),
                                "test_filename": finding.get("exploit_test_filename", ""),
                                "test_source": finding.get("exploit_test_source", ""),
                            },
                            "http_response": resp,
                            "reproduction_steps": finding.get("reproduction_steps", []),
                            "source": finding.get("source", ""),
                            "kb_match": finding.get("kb_match"),
                            "related_cves": finding.get("related_cves", []),
                            "ml_assessment": finding.get("ml_assessment"),
                        }
                        confirmed.append(entry)
                    
                    # RL feedback for both confirmed and failed attempts
                    if self.rl_engine:
                        try:
                            rl_action = finding.get("rl_action") or {}
                            action = Action(
                                strategy=rl_action.get("strategy", "standard"),
                                payload_variant=rl_action.get("payload_variant", 0),
                            )
                            es = EngagementState(
                                vuln_type=finding.get("vuln_id", "unknown"),
                                target_language="javascript",
                            )
                            is_confirmed = status == "confirmed"
                            next_es = EngagementState(
                                vuln_type=es.vuln_type,
                                target_language=es.target_language,
                                previous_attempts=1,
                                last_outcome="confirmed" if is_confirmed else (
                                    "failed" if status == "not_exploitable" else "unknown"
                                ),
                            )
                            self.rl_engine.record_outcome(
                                es,
                                action,
                                next_es,
                                confirmed=is_confirmed,
                                severity=finding.get("severity", "high"),
                                confidence=finding.get("confidence", 0.0),
                            )
                        except Exception as e:
                            logger.debug(f"[HANDLER] RL feedback failed: {e}")
                
                state.confirmed_vulnerabilities = confirmed
                summary.update({
                    "confirmed": len(confirmed),
                    "tested": sum(
                        1 for f in state.static_findings
                        if f.get("status") in ("confirmed", "not_exploitable", "error")
                    ),
                })
                logger.info(f"[HANDLER] Validation: {len(confirmed)} confirmed vulnerabilities")
            except Exception as e:
                logger.error(f"[HANDLER] Validation failed: {e}", exc_info=True)
                summary = {"status": "failed", "error": str(e)}
            state.phase_results["validation"] = summary
            return summary
        
        async def fp_review_handler(node, state: OrchestratorState):
            """Independent false-positive review of the reporter's draft findings.

            The confirmed findings — the report payload the reporter would
            render — are sent to the false-positive confirmor agent. It debates
            each finding with its author agent (prosecutor -> defender ->
            arbiter), re-analyzes the confirmed severity, and forwards its
            verdicts back to the reporter: false positives are moved out of
            the confirmed list and severity adjustments are recorded.
            """
            logger.info(f"[HANDLER] FP Review: {node.objective}")
            summary: dict[str, Any] = {"status": "completed"}
            try:
                from vos.agents.fp_confirmor import review_draft_report

                ecosystem = _engagement_ecosystem(state)

                # Exploit-to-confirmation: high-signal static leads get real
                # PoC execution BEFORE adjudication. CONFIRMED survivors join
                # the review set with their proof attached, so the FP
                # confirmor debates grounded in executed-exploit evidence.
                confirm_summary: dict[str, Any] = {}

                # C/C++ leads: synthesize standalone PoC harnesses so the
                # confirmation loop can COMPILE AND EXECUTE target-derived
                # code with sanitizers. Full builds of large C++ targets are
                # infeasible on research hosts, so harnesses embed the
                # extracted function plus minimal stubs (LLM-authored).
                try:
                    from vos.agents.cpp_harness import has_cpp_toolchain
                    from vos.agents.confirmation_agent import generate_cpp_harness

                    if has_cpp_toolchain() and self._last_scan_type != "quick":
                        cpp_exts = (".cpp", ".c", ".cc", ".cxx", ".h", ".hpp")
                        severity_rank = {
                            "critical": 0, "high": 1, "medium": 2, "low": 3,
                        }
                        cpp_candidates = [
                            f for f in state.static_findings
                            if not f.get("cpp_harness_source")
                            and not f.get("confirmation")
                            and str(f.get("status") or "")
                            not in ("confirmed", "not_exploitable", "error")
                            and str(f.get("file_path", "")).endswith(cpp_exts)
                        ]
                        cpp_candidates.sort(
                            key=lambda f: severity_rank.get(
                                str(f.get("severity", "")).lower(), 4
                            )
                        )
                        synthesized = 0
                        for finding in cpp_candidates[:3]:
                            source = await generate_cpp_harness(
                                finding, Path(state.target_path)
                            )
                            if source:
                                finding["cpp_harness_source"] = source
                                synthesized += 1
                        confirm_summary["cpp_harnesses_synthesized"] = synthesized
                        if synthesized:
                            logger.info(
                                f"[HANDLER] Synthesized {synthesized} standalone "
                                f"C++ PoC harness(es) for compiled confirmation"
                            )
                except Exception as cpp_exc:
                    logger.warning(f"[HANDLER] C++ harness synthesis failed: {cpp_exc}")

                try:
                    from vos.agents.confirmation_agent import (
                        HARNESS_DIRNAME,
                        STATUS_CONFIRMED,
                        confirm_leads,
                    )
                    verdicts, confirm_summary = await confirm_leads(
                        state.static_findings,
                        state.target_path,
                    )
                    verdict_by_id = {
                        v.get("lead_id"): v for v in verdicts if v.get("lead_id")
                    }
                    for finding in state.static_findings:
                        verdict = verdict_by_id.get(finding.get("id"))
                        if verdict:
                            finding["confirmation"] = verdict

                    existing_ids = {
                        cf.get("id") for cf in state.confirmed_vulnerabilities
                    }
                    promoted = 0
                    for verdict in verdicts:
                        if verdict.get("status") != STATUS_CONFIRMED:
                            continue
                        finding = next(
                            (
                                f for f in state.static_findings
                                if f.get("id") == verdict.get("lead_id")
                            ),
                            None,
                        )
                        if not finding or finding.get("id") in existing_ids:
                            continue
                        state.confirmed_vulnerabilities.append({
                            "id": finding.get("id"),
                            "vuln_id": finding.get("vuln_id"),
                            "vuln_name": finding.get("vuln_name"),
                            "category": finding.get("category"),
                            "severity": finding.get("severity"),
                            "cwe": finding.get("cwe"),
                            "file_path": finding.get("file_path"),
                            "line_number": finding.get("line_number"),
                            "function_name": finding.get("function_name"),
                            "vulnerable_code": finding.get("vulnerable_code"),
                            "full_function": finding.get("full_function"),
                            "why_vulnerable": finding.get("why_vulnerable"),
                            "security_impact": finding.get("security_impact"),
                            "exploitation_evidence": list(
                                finding.get("exploitation_evidence") or []
                            ) + [
                                f"PoC confirmation: {e}"
                                for e in (verdict.get("evidence") or [])
                            ],
                            "confidence": 0.95,
                            "exploit": {
                                "method": "POC-HARNESS",
                                "endpoint": "",
                                "payload": "",
                                "headers": {},
                                "runner": "confirmation_agent",
                                "test_filename": (
                                    f"{HARNESS_DIRNAME}/harness.cpp"
                                    if finding.get("cpp_harness_source")
                                    else f"{HARNESS_DIRNAME}/main.go"
                                ),
                                "test_source": "",
                            },
                            "http_response": {
                                "output_preview": (verdict.get("harness_output_tail") or "")[:2000]
                            },
                            "reproduction_steps": finding.get("reproduction_steps") or [],
                            "source": finding.get("source", ""),
                            "kb_match": finding.get("kb_match"),
                            "related_cves": finding.get("related_cves") or [],
                            "ml_assessment": finding.get("ml_assessment"),
                            "confirmation": verdict,
                        })
                        promoted += 1
                    confirm_summary["promoted"] = promoted
                except Exception as confirm_exc:
                    logger.warning(f"[HANDLER] Confirmation loop failed: {confirm_exc}")
                    confirm_summary = {"error": str(confirm_exc)}
                summary["confirmations"] = confirm_summary

                reviews, review_summary = await review_draft_report(
                    state.confirmed_vulnerabilities,
                    repo_path=Path(state.target_path),
                    ecosystem=ecosystem,
                )

                reviews_by_id = {
                    r.get("finding_id"): r for r in reviews if r.get("finding_id")
                }
                final: list[dict] = []
                false_positives: list[dict] = []
                for vuln in state.confirmed_vulnerabilities:
                    review = reviews_by_id.get(vuln.get("id"))
                    if not review:
                        final.append(vuln)
                        continue
                    vuln["fp_review"] = review
                    if review.get("review_mode") == "llm_debate" and review.get("is_false_positive"):
                        false_positives.append(vuln)
                        continue
                    if review.get("severity_changed"):
                        vuln["pre_review_severity"] = vuln.get("severity")
                        vuln["severity"] = review.get("confirmed_severity")
                    final.append(vuln)

                state.confirmed_vulnerabilities = final

                # Kill-chain assembly over the FINAL (post-review) confirmed
                # findings: Decepticon-style chain analysis with evidence-gap
                # reporting. Rule-based; never affects the review verdicts.
                try:
                    from vos.agents.attack_chains import build_attack_chains
                    state.attack_chains = build_attack_chains(final)
                except Exception as chain_exc:
                    logger.debug(f"[HANDLER] Attack chain assembly failed: {chain_exc}")

                summary.update({
                    "attack_chains": len(getattr(state, "attack_chains", None) or []),
                    "reviewed": review_summary.get("reviewed", 0),
                    "false_positives": len(false_positives),
                    "severity_adjusted": review_summary.get("severity_adjusted", 0),
                    "maintained": review_summary.get("maintained", 0),
                    "llm_debates": review_summary.get("llm_debates", 0),
                    "heuristic_fallbacks": review_summary.get("heuristic_fallbacks", 0),
                    "reviews": reviews,
                    "false_positive_findings": [
                        {
                            "vuln_id": v.get("vuln_id"),
                            "vuln_name": v.get("vuln_name"),
                            "file_path": v.get("file_path"),
                            "line_number": v.get("line_number"),
                            "severity": v.get("severity"),
                            "review": v.get("fp_review") or {},
                        }
                        for v in false_positives
                    ],
                })
                if review_summary.get("error"):
                    summary["error"] = review_summary["error"]
                logger.info(
                    f"[HANDLER] FP Review: {summary['reviewed']} reviewed, "
                    f"{summary['false_positives']} false positives moved out, "
                    f"{summary['severity_adjusted']} severity-adjusted"
                )
            except Exception as e:
                logger.error(f"[HANDLER] FP review failed: {e}", exc_info=True)
                summary = {"status": "failed", "error": str(e)}
            state.phase_results["fp_review"] = summary
            return summary
        
        async def reporting_handler(node, state: OrchestratorState):
            """Write the markdown + JSON report and clean up the target container."""
            logger.info(f"[HANDLER] Reporting: {node.objective}")
            summary: dict[str, Any] = {"status": "completed"}
            try:
                # Kill-chain assembly fallback: graphs without an fp_review
                # phase (standard/no-docker) still get chain analysis here.
                if not getattr(state, "attack_chains", None) and state.confirmed_vulnerabilities:
                    try:
                        from vos.agents.attack_chains import build_attack_chains
                        state.attack_chains = build_attack_chains(state.confirmed_vulnerabilities)
                    except Exception as chain_exc:
                        logger.debug(f"[HANDLER] Attack chain assembly failed: {chain_exc}")

                report_dir = Path(__file__).resolve().parent.parent / "reports"
                report_dir.mkdir(parents=True, exist_ok=True)
                timestamp = datetime.utcnow().strftime("%Y%m%d-%H%M%S")
                safe_name = "".join(
                    c if c.isalnum() or c in "._-" else "_"
                    for c in (state.target_name or Path(state.target_path).name or "target")
                )
                md_path = report_dir / f"god_mode_{safe_name}_{state.investigation_id}_{timestamp}.md"
                json_path = md_path.with_suffix(".json")

                # Persist zero-day exploit artifacts (crafted variants,
                # execution records, KB payload variants) to disk so working
                # exploits survive the engagement — their file locations are
                # rendered into this report.
                zero_day_artifacts: dict[str, Any] = {}
                try:
                    zd_poc_dir = report_dir / "poc" / str(state.investigation_id) / "zeroday"
                    zero_day_artifacts = save_zero_day_artifacts(state, zd_poc_dir)
                    if zero_day_artifacts:
                        state.metadata["zero_day_artifacts"] = zero_day_artifacts
                        logger.info(
                            f"[HANDLER] Zero-day artifacts saved: "
                            f"{len(zero_day_artifacts.get('files', []))} files in "
                            f"{zero_day_artifacts.get('directory')}"
                        )
                except Exception as zd_exc:
                    logger.warning(f"[HANDLER] Zero-day artifact save failed: {zd_exc}")

                # CVE-style advisories for novel (no-CVE-match) confirmed
                # findings, plus a filing-ready CVE Request draft.
                try:
                    from vos.knowledge.advisories import generate_advisories

                    adv_dir = report_dir / "advisories" / str(state.investigation_id)
                    advisories = generate_advisories(state, adv_dir)
                    if advisories:
                        state.metadata["advisories"] = advisories
                except Exception as adv_exc:
                    logger.warning(f"[HANDLER] Advisory generation failed: {adv_exc}")

                lines: list[str] = []
                lines.append(f"# VOS God Mode Report — {state.target_name or safe_name}")
                lines.append("")
                lines.append(f"- **Investigation:** `{state.investigation_id}`")
                lines.append(f"- **Target path:** `{state.target_path}`")
                lines.append(f"- **Target URL:** {state.target_url or (state.docker_target or {}).get('url', 'N/A')}")
                lines.append(f"- **Generated:** {timestamp} UTC")
                try:
                    elapsed = (datetime.utcnow() - datetime.fromisoformat(state.started_at)).total_seconds()
                except Exception:
                    elapsed = state.duration_seconds
                lines.append(f"- **Duration:** {elapsed:.1f}s")
                lines.append(f"- **Routes discovered:** {state.phase_results.get('recon', {}).get('routes', 0)}")
                lines.append("")
                lines.append("## Summary")
                lines.append("")
                lines.append("| Metric | Value |")
                lines.append("|---|---|")
                lines.append(f"| Static findings | {len(state.static_findings)} |")
                lines.append(f"| Dynamically tested | {len(state.dynamic_findings)} |")
                lines.append(f"| Confirmed vulnerabilities | {len(state.confirmed_vulnerabilities)} |")
                for phase_name, phase_result in state.phase_results.items():
                    status = phase_result.get("status", "?") if isinstance(phase_result, dict) else "?"
                    lines.append(f"| Phase `{phase_name}` | {status} |")
                lines.append("")
                
                # Confirmed vulnerabilities
                lines.append("## Confirmed Vulnerabilities")
                lines.append("")
                if not state.confirmed_vulnerabilities:
                    lines.append("No vulnerabilities were dynamically confirmed.")
                    lines.append("")
                for idx, vuln in enumerate(state.confirmed_vulnerabilities, 1):
                    lines.append(
                        f"### {idx}. {vuln.get('vuln_name') or vuln.get('vuln_id')} "
                        f"({vuln.get('severity', 'unknown').upper()}, {vuln.get('cwe', 'N/A')})"
                    )
                    lines.append("")
                    lines.append(f"- **Location:** `{vuln.get('file_path')}:{vuln.get('line_number')}`")
                    lines.append(f"- **Function:** `{vuln.get('function_name', 'unknown')}`")
                    lines.append(f"- **Confidence:** {vuln.get('confidence', 0.0)}")
                    ml = vuln.get("ml_assessment") or {}
                    if ml.get("type"):
                        ml_line = (
                            f"- **ML model assessment (local, instant):** type "
                            f"{ml['type']['label']} ({ml['type']['confidence']:.0%})"
                        )
                        if ml.get("severity"):
                            ml_line += (
                                f", severity {ml['severity']['label']} "
                                f"({ml['severity']['confidence']:.0%})"
                            )
                        if (ml.get("exploitability") or {}).get("positive"):
                            ml_line += ", public-exploit signal"
                        lines.append(ml_line)
                    if vuln.get("pre_review_severity"):
                        lines.append(
                            f"- **Severity adjusted by FP review:** "
                            f"{vuln.get('pre_review_severity')} → {vuln.get('severity')}"
                        )
                    lines.append(f"- **Why vulnerable:** {vuln.get('why_vulnerable', '')}")
                    lines.append(f"- **Security impact:** {vuln.get('security_impact', '')}")
                    lines.append(f"- **Evidence:** {', '.join(vuln.get('exploitation_evidence', []))}")
                    exploit = vuln.get("exploit") or {}
                    lines.append(
                        f"- **Exploit request:** `{exploit.get('method')} {exploit.get('endpoint')}`"
                    )
                    if exploit.get("headers"):
                        lines.append(f"- **Headers:** `{json.dumps(exploit.get('headers'))}`")
                    if exploit.get("payload"):
                        lines.append(f"- **Payload:** `{exploit.get('payload')}`")
                    http_resp = vuln.get("http_response") or {}
                    if exploit.get("method") == "ANCHOR-TEST":
                        # Solana localnet PoC execution evidence
                        lines.append(f"- **PoC test:** `{exploit.get('test_filename') or exploit.get('endpoint')}`")
                        if exploit.get("runner"):
                            lines.append(f"- **PoC runner:** `{exploit.get('runner')}`")
                        if http_resp.get("build_command"):
                            lines.append(f"- **Build command:** `{http_resp.get('build_command')}`")
                        if http_resp.get("test_command"):
                            lines.append(f"- **Test command:** `{http_resp.get('test_command')}`")
                        if http_resp.get("exit_code") is not None:
                            lines.append(f"- **Exit code:** {http_resp.get('exit_code')}")
                        if http_resp.get("duration_seconds") is not None:
                            lines.append(f"- **Duration:** {http_resp.get('duration_seconds')}s")
                        if http_resp.get("poc_artifact"):
                            lines.append(f"- **PoC artifact:** `{http_resp.get('poc_artifact')}`")
                        poc_evidence = http_resp.get("poc_evidence") or {}
                        if poc_evidence:
                            lines.append(f"- **On-chain evidence:** `{json.dumps(poc_evidence)}`")
                        if http_resp.get("output_preview"):
                            lines.append("- **PoC output preview:**")
                            lines.append("")
                            lines.append("```")
                            lines.append(http_resp.get("output_preview") or "")
                            lines.append("```")
                        if exploit.get("test_source"):
                            lines.append("")
                            lines.append("**Generated PoC test:**")
                            lines.append("")
                            lines.append("```typescript")
                            lines.append(exploit.get("test_source") or "")
                            lines.append("```")
                    else:
                        lines.append(f"- **HTTP response:** status {http_resp.get('status_code')}")
                        lines.append(f"- **Response preview:** `{(http_resp.get('body_preview') or '')[:300]}`")
                    lines.append("")
                    lines.append("**Vulnerable code:**")
                    lines.append("")
                    lines.append("```")
                    lines.append(vuln.get("vulnerable_code") or "")
                    lines.append("```")
                    lines.append("")
                    if vuln.get("full_function"):
                        lines.append("**Full function:**")
                        lines.append("")
                        lines.append("```")
                        lines.append((vuln.get("full_function") or "")[:2000])
                        lines.append("```")
                        lines.append("")
                    steps = vuln.get("reproduction_steps") or []
                    if steps:
                        lines.append("**Reproduction steps:**")
                        lines.append("")
                        for step in steps:
                            lines.append(f"{step}")
                        lines.append("")
                
                # Independent false-positive review verdicts (fp_review phase):
                # the reporter's draft findings were debated with the FP
                # confirmor agent before this report was finalised.
                fp_review = state.phase_results.get("fp_review") or {}
                if fp_review.get("status") == "completed" and (
                    fp_review.get("reviews") or fp_review.get("false_positive_findings")
                ):
                    lines.append("## Independent Verification (False-Positive Review)")
                    lines.append("")
                    lines.append(
                        "Each confirmed finding was adversarially reviewed by the "
                        "false-positive confirmor agent: it debated the finding's "
                        "author agent (prosecutor → defender → arbiter), re-analyzed "
                        "the confirmed severity, and checked what the PoC missed. "
                        "The verdicts below are part of this final report."
                    )
                    lines.append("")
                    lines.append(
                        f"- **Reviewed:** {fp_review.get('reviewed', 0)} | "
                        f"**False positives moved out:** {fp_review.get('false_positives', 0)} | "
                        f"**Severity adjusted:** {fp_review.get('severity_adjusted', 0)} | "
                        f"**Maintained:** {fp_review.get('maintained', 0)} | "
                        f"**LLM debates:** {fp_review.get('llm_debates', 0)}, "
                        f"**heuristic fallbacks:** {fp_review.get('heuristic_fallbacks', 0)}"
                    )
                    lines.append("")
                    for review in fp_review.get("reviews", []):
                        if review.get("is_false_positive"):
                            verdict = "FALSE POSITIVE (moved out of confirmed)"
                        elif review.get("severity_changed"):
                            verdict = (
                                f"CONFIRMED — severity adjusted "
                                f"{review.get('original_severity')} → {review.get('confirmed_severity')}"
                            )
                        else:
                            verdict = f"CONFIRMED at {review.get('confirmed_severity')}"
                        lines.append(
                            f"### {review.get('vuln_id') or 'finding'} — "
                            f"`{review.get('location')}` — {verdict}"
                        )
                        lines.append("")
                        lines.append(
                            f"- **Review mode:** {review.get('review_mode')} "
                            f"(confidence {float(review.get('confidence') or 0):.2f}, "
                            f"author agent: {review.get('author_agent', '?')})"
                        )
                        if review.get("impact_assessment"):
                            lines.append(
                                f"- **Impact established:** {review.get('impact_assessment')}"
                            )
                        if review.get("what_it_affects"):
                            lines.append(
                                f"- **What it actually affects:** {review.get('what_it_affects')}"
                            )
                        missed = review.get("poc_missed") or []
                        if missed:
                            lines.append("- **PoC missed / additional checks needed:**")
                            for item in missed:
                                lines.append(f"  - {item}")
                        if review.get("reasoning"):
                            lines.append(f"- **Arbiter reasoning:** {review.get('reasoning')}")
                        debate = review.get("debate") or {}
                        prosecutor = debate.get("prosecutor") or {}
                        defender = debate.get("defender") or {}
                        if prosecutor.get("weakest_evidence"):
                            lines.append(
                                f"- **Prosecutor — weakest evidence:** "
                                f"{prosecutor.get('weakest_evidence')}"
                            )
                        if prosecutor.get("severity_challenge"):
                            lines.append(
                                f"- **Prosecutor — severity challenge:** "
                                f"{prosecutor.get('severity_challenge')}"
                            )
                        if defender.get("defense"):
                            lines.append(f"- **Defender:** {defender.get('defense')}")
                        concessions = defender.get("concessions") or []
                        if concessions:
                            lines.append(
                                "- **Defender concessions:** " + "; ".join(concessions)
                            )
                        lines.append("")
                    fp_list = fp_review.get("false_positive_findings") or []
                    if fp_list:
                        lines.append(
                            "### False-Positive Findings (excluded from confirmed list)"
                        )
                        lines.append("")
                        for fp_entry in fp_list:
                            lines.append(
                                f"- `{fp_entry.get('vuln_name') or fp_entry.get('vuln_id')}` at "
                                f"`{fp_entry.get('file_path')}:{fp_entry.get('line_number')}` "
                                f"(claimed {fp_entry.get('severity')})"
                            )
                        lines.append("")

                # Confirmation attempts: exploit-to-confirmation verdicts
                # produced before adjudication (harnesses compiled against
                # the target's own code).
                confirmations = [
                    f for f in state.static_findings if f.get("confirmation")
                ]
                if confirmations:
                    lines.append("## Confirmation Attempts (Exploit-to-Confirmation)")
                    lines.append("")
                    lines.append(
                        "High-signal static leads were put through real PoC "
                        "harnesses compiled against the target's own code. "
                        "Verdicts are evidence-based: CONFIRMED means the "
                        "harness observed the impact artifact; DISMISSED means "
                        "the harness ran and disproved exploitability; "
                        "UNTESTED states why the lead could not be proven."
                    )
                    lines.append("")
                    for finding in confirmations:
                        verdict = finding["confirmation"]
                        lines.append(
                            f"### {verdict.get('vuln_id')} — "
                            f"`{verdict.get('location')}` — "
                            f"**{verdict.get('status')}**"
                        )
                        lines.append("")
                        lines.append(f"- **Harness:** {verdict.get('harness')}")
                        lines.append(f"- **Reason:** {verdict.get('reason', '')}")
                        for ev in verdict.get("evidence") or []:
                            lines.append(f"- **Evidence:** {ev}")
                        tail = (verdict.get("harness_output_tail") or "").strip()
                        if tail:
                            lines.append("- **Harness output:**")
                            lines.append("")
                            lines.append("```")
                            lines.append(tail[-1200:])
                            lines.append("```")
                        lines.append("")

                # Attack chains: kill-chain analysis assembled from the
                # confirmed findings (rule-based, evidence-grounded).
                if getattr(state, "attack_chains", None):
                    lines.append("## Attack Chains (Kill-Chain Analysis)")
                    lines.append("")
                    lines.append(
                        "Confirmed findings were assembled into kill chains from "
                        "their dynamic evidence. Chains list only demonstrated "
                        "links and state exactly what evidence is still missing."
                    )
                    lines.append("")
                    for chain in state.attack_chains:
                        lines.append(
                            f"### {chain.get('chain_id')} — combined severity: "
                            f"**{str(chain.get('combined_severity', '?')).upper()}** "
                            f"(confidence {chain.get('combined_confidence', 0)})"
                        )
                        lines.append("")
                        lines.append(f"- **Chain:** {chain.get('narrative', '')}")
                        lines.append(
                            f"- **Combined impact:** {chain.get('combined_impact', '')}"
                        )
                        lines.append(
                            f"- **Roles demonstrated:** "
                            f"{' → '.join(chain.get('roles', []))}"
                        )
                        lines.append("")
                        lines.append("**Links (all dynamically evidenced):**")
                        lines.append("")
                        for link in chain.get("links", []):
                            lines.append(
                                f"- [{link.get('role')}] "
                                f"`{link.get('vuln_id')}` at "
                                f"`{link.get('file_path')}:{link.get('line_number')}` "
                                f"({link.get('severity')}, confidence "
                                f"{link.get('confidence', 0)})"
                            )
                        gaps = chain.get("evidence_gaps") or []
                        if gaps:
                            lines.append("")
                            lines.append(
                                "**Evidence gaps (what an attacker still lacks — "
                                "further testing targets):**"
                            )
                            for gap in gaps:
                                lines.append(f"- {gap}")
                        lines.append("")

                # Exploit reasoning — the engine's "brain" thinking about each
                # candidate, not just a signature match.
                reasoned = [
                    f for f in state.static_findings if f.get("exploit_hypothesis")
                ]
                if reasoned:
                    lines.append("## Exploit Reasoning (AI Analysis)")
                    lines.append("")
                    lines.append(
                        "The engine reasoned about each candidate instead of only "
                        "matching a CVE signature:"
                    )
                    lines.append("")
                    for finding in reasoned:
                        hyp = finding.get("exploit_hypothesis") or {}
                        lines.append(
                            f"### {finding.get('vuln_id')} — "
                            f"`{Path(finding.get('file_path', '')).name}:"
                            f"{finding.get('line_number')}` — verdict: "
                            f"**{hyp.get('verdict', '?')}** "
                            f"(confidence {float(hyp.get('confidence', 0) or 0):.2f})"
                        )
                        lines.append("")
                        if hyp.get("reasoning"):
                            lines.append(f"> {hyp.get('reasoning')}")
                            lines.append("")
                        if hyp.get("attack_scenario"):
                            lines.append("**Attack scenario:**")
                            for i, step in enumerate(hyp.get("attack_scenario"), 1):
                                lines.append(f"{i}. {step}")
                            lines.append("")
                        if hyp.get("expected_if_vulnerable"):
                            lines.append(
                                f"- **If truly vulnerable:** {hyp.get('expected_if_vulnerable')}"
                            )
                        if hyp.get("expected_if_safe"):
                            lines.append(
                                f"- **If actually safe:** {hyp.get('expected_if_safe')}"
                            )
                        if hyp.get("test_strategy"):
                            lines.append(
                                f"- **Decisive test:** {hyp.get('test_strategy')}"
                            )
                        lines.append("")

                # Zero-day exploits: crafted by the engine and actually tried.
                zero_day_exploits = state.metadata.get("zero_day_exploits") or []
                zero_day_results = state.metadata.get("zero_day_results") or []
                if zero_day_exploits or zero_day_results:
                    lines.append("## Zero-Day Exploits (Crafted & Tried)")
                    lines.append("")
                    zd_artifacts = state.metadata.get("zero_day_artifacts") or {}
                    if zd_artifacts.get("directory"):
                        lines.append(
                            f"**Saved exploit files (all zero-day artifacts are "
                            f"persisted on disk):** `{zd_artifacts['directory']}` "
                            f"({len(zd_artifacts.get('files', []))} files, see "
                            f"INDEX.md and bundle.json inside)"
                        )
                        lines.append("")
                    zd_files_by_variant = zd_artifacts.get("by_variant") or {}
                    if zero_day_exploits:
                        lines.append("### Crafted variants")
                        lines.append("")
                        for zd_idx, zd in enumerate(zero_day_exploits, 1):
                            lines.append(
                                f"- **{zd.get('title', 'zero-day')}** — "
                                f"{zd.get('technique', '')}"
                            )
                            if zd.get("novelty"):
                                lines.append(f"  - Novelty: {zd.get('novelty')}")
                            if zd.get("expected_result"):
                                lines.append(f"  - Expected: {zd.get('expected_result')}")
                            artifact_file = zd_files_by_variant.get(str(zd_idx))
                            if artifact_file:
                                lines.append(f"  - **Saved exploit file:** `{artifact_file}`")
                        lines.append("")
                    if zero_day_results:
                        lines.append("### Execution results against the live target")
                        lines.append("")
                        lines.append("| Zero-day PoC | Buy amount | Result | Evidence |")
                        lines.append("|---|---|---|---|")
                        for zr in zero_day_results:
                            result_label = (
                                "CONFIRMED" if zr.get("confirmed")
                                else str(zr.get("status", "?"))
                            )
                            evidence = "; ".join(zr.get("evidence", []) or [])[:160]
                            lines.append(
                                f"| `{zr.get('test_filename', '')}` | "
                                f"{zr.get('buy_amount')} | {result_label} | {evidence} |"
                            )
                        lines.append("")
                        exec_records = zd_artifacts.get("by_execution") or []
                        for zr_idx, zr in enumerate(zero_day_results):
                            if zr.get("confirmed") and zr.get("poc_evidence"):
                                lines.append(
                                    f"- On-chain evidence ({zr.get('test_filename')}): "
                                    f"`{json.dumps(zr.get('poc_evidence'))}`"
                                )
                        for exec_idx, ex in enumerate(exec_records):
                            loc_lines = [
                                f"- **Execution record ({ex.get('label')}):** `{ex.get('file')}`"
                            ]
                            if ex.get("poc_artifact"):
                                loc_lines.append(
                                    f"  - Runner PoC artifact: `{ex['poc_artifact']}`"
                                )
                            lines.extend(loc_lines)
                        lines.append("")

                # Autonomous web research intelligence.
                research = state.metadata.get("research") or {}
                if research:
                    lines.append("## Web Research Intelligence")
                    lines.append("")
                    poc_total = sum(
                        len((info or {}).get("poc_refs") or [])
                        for info in research.values()
                    )
                    lines.append(
                        f"- Findings researched: {len(research)}; "
                        f"public PoC references collected: {poc_total}"
                    )
                    for fid, info in list(research.items())[:10]:
                        refs = (info or {}).get("poc_refs") or []
                        for ref in refs[:3]:
                            lines.append(
                                f"- `{fid}`: [{str(ref.get('title', ''))[:70]}]"
                                f"({ref.get('url', '')})"
                            )
                    lines.append("")

                # Deep-reasoning traces (four-pass protocol verdicts).
                traces = state.metadata.get("reasoning_traces") or []
                if traces:
                    lines.append("## Deep-Reasoning Traces")
                    lines.append("")
                    lines.append(
                        "| Finding | Verdict | Severity | Confidence | Exploitability | Action |"
                    )
                    lines.append("|---|---|---|---|---|---|")
                    for trace in traces:
                        verdict = trace.get("verdict") or {}
                        lines.append(
                            f"| `{trace.get('finding_id', '?')}` "
                            f"({trace.get('vuln_id', '?')}) | {verdict.get('verdict', '?')} | "
                            f"{verdict.get('severity', '?')} | {verdict.get('confidence', '?')} | "
                            f"{verdict.get('exploitability', '?')} | {verdict.get('action', '?')} |"
                        )
                    lines.append("")

                # Novel-finding advisories (CVE-Request-ready).
                advisories = state.metadata.get("advisories") or []
                if advisories:
                    lines.append("## Novel-Finding Advisories (CVE-Request-Ready)")
                    lines.append("")
                    for adv in advisories:
                        lines.append(
                            f"- **{adv.get('id')}** — {adv.get('title')} "
                            f"({str(adv.get('severity', '?')).upper()}) — "
                            f"`{adv.get('md_path', '')}`"
                        )
                    draft = state.metadata.get("advisory_draft")
                    if draft:
                        lines.append(f"- CVE Request draft: `{draft}`")
                    lines.append("")

                # Static findings table
                lines.append("## Static Findings")
                lines.append("")
                lines.append("| # | Type | File | Line | Status | Endpoint | Confidence |")
                lines.append("|---|---|---|---|---|---|---|")
                for idx, finding in enumerate(state.static_findings, 1):
                    rel_path = str(finding.get("file_path", ""))
                    lines.append(
                        f"| {idx} | {finding.get('vuln_id', '')} | `{rel_path}` | "
                        f"{finding.get('line_number', 0)} | {finding.get('status', '')} | "
                        f"`{finding.get('exploit_method', '')} {finding.get('exploit_endpoint', '')}` | "
                        f"{finding.get('confidence', 0.0)} |"
                    )
                lines.append("")
                
                # Recon
                recon = state.phase_results.get("recon", {})
                if recon.get("status") == "completed":
                    lines.append("## Reconnaissance")
                    lines.append("")
                    lines.append(f"- **Files:** {recon.get('files', 0)}")
                    lines.append(f"- **Languages:** {', '.join(recon.get('languages', []))}")
                    lines.append(f"- **Frameworks:** {', '.join(recon.get('frameworks', []))}")
                    lines.append(f"- **Routes discovered:** {recon.get('routes', 0)}")
                    endpoints = recon.get("endpoints", [])[:20]
                    if endpoints:
                        lines.append("")
                        lines.append("**Sample routes:**")
                        lines.append("")
                        for ep in endpoints:
                            lines.append(
                                f"- `{ep.get('method', 'GET')} {ep.get('path', '')}` "
                                f"({Path(ep.get('file', '')).name}:{ep.get('line', 0)})"
                            )
                    lines.append("")
                
                # Subsystem stats
                lines.append("## Subsystem Statistics")
                lines.append("")
                lines.append(f"- **RL:** `{json.dumps(self.rl_engine.get_stats() if self.rl_engine else {}, default=str)}`")
                lines.append(f"- **Knowledge Graph:** `{json.dumps(self.knowledge_graph.get_stats() if self.knowledge_graph else {}, default=str)}`")
                lines.append(f"- **Behavioral ML:** `{json.dumps(self.behavioral_analyzer.get_stats() if self.behavioral_analyzer else {}, default=str)}`")
                lines.append("")
                
                md_path.write_text("\n".join(lines), encoding="utf-8")
                
                json_payload = {
                    "investigation_id": state.investigation_id,
                    "target_name": state.target_name,
                    "target_path": state.target_path,
                    "target_url": state.target_url,
                    "generated_at": timestamp,
                    "summary": {
                        "static_findings": len(state.static_findings),
                        "dynamic_tested": len(state.dynamic_findings),
                        "confirmed": len(state.confirmed_vulnerabilities),
                        "duration_seconds": round(elapsed, 2),
                    },
                    "phase_results": state.phase_results,
                    "confirmed_vulnerabilities": state.confirmed_vulnerabilities,
                    "static_findings": state.static_findings,
                    "attack_chains": getattr(state, "attack_chains", None) or [],
                    "zero_day_artifacts": state.metadata.get("zero_day_artifacts") or {},
                    "advisories": state.metadata.get("advisories") or [],
                    "advisory_draft": state.metadata.get("advisory_draft", ""),
                    "research": state.metadata.get("research") or {},
                    "reasoning_traces": state.metadata.get("reasoning_traces") or [],
                    "rl_stats": self.rl_engine.get_stats() if self.rl_engine else {},
                    "kg_stats": self.knowledge_graph.get_stats() if self.knowledge_graph else {},
                    "ml_stats": self.behavioral_analyzer.get_stats() if self.behavioral_analyzer else {},
                }
                json_path.write_text(
                    json.dumps(json_payload, indent=2, default=str), encoding="utf-8"
                )
                
                state.metadata["report_path"] = str(md_path)
                state.metadata["report_json"] = str(json_path)
                summary.update({
                    "report": str(md_path),
                    "json_report": str(json_path),
                    "confirmed": len(state.confirmed_vulnerabilities),
                })
                logger.info(f"[HANDLER] Report written: {md_path}")
            except Exception as e:
                logger.error(f"[HANDLER] Reporting failed: {e}", exc_info=True)
                summary = {"status": "failed", "error": str(e)}
            finally:
                self._cleanup_target(state)
            state.phase_results["reporting"] = summary
            return summary
        
        async def zeroday_synthesis_handler(node, state: OrchestratorState):
            """Craft zero-day exploit variants and make them executable.

            This is not a payload listing: the engine reasons about each open
            finding, invents a novel exploit variant, and (when a real runner
            exists for the target) turns it into an executable spec that the
            dynamic-test stage actually runs against a live target.
            """
            logger.info(f"[HANDLER] Zero-Day Synthesis: {node.objective}")
            summary: dict[str, Any] = {"status": "completed"}
            try:
                repo_path = Path(state.target_path)
                is_solana = bool(state.metadata.get("recon", {}).get("is_solana"))
                ecosystem = _engagement_ecosystem(state)

                open_findings = [
                    f for f in state.static_findings
                    if f.get("status") != "confirmed"
                ]

                # 1) AI-crafted zero-day strategies (reasoning-driven, novel).
                zero_days: list[dict] = []
                craft_summary: dict[str, Any] = {}
                try:
                    from vos.agents.exploit_reasoning import craft_zero_day_exploits
                    zero_days, craft_summary = await craft_zero_day_exploits(
                        open_findings,
                        hypotheses=[
                            f.get("exploit_hypothesis")
                            for f in open_findings
                            if f.get("exploit_hypothesis")
                        ],
                        repo_path=repo_path,
                        ecosystem=ecosystem,
                    )
                except Exception as craft_exc:
                    logger.warning(f"[HANDLER] Zero-day crafting failed: {craft_exc}")
                    craft_summary = {"error": str(craft_exc)}

                # 2) Make zero-days executable where a real runner exists.
                zero_day_specs: list[dict] = []
                if is_solana:
                    try:
                        from vos.agents.solana_tester import build_solana_zero_day_spec

                        def _add_spec(finding_id: str, technique: str, buy_amount: int):
                            spec = build_solana_zero_day_spec(
                                repo_path,
                                finding_id,
                                technique=technique,
                                buy_amount=buy_amount,
                                listing_sol=2,
                            )
                            if spec and spec not in zero_day_specs:
                                zero_day_specs.append(spec)

                        # Deterministic zero-day: pure zero-royalty buy.
                        for finding in open_findings:
                            if finding.get("vuln_id") == "tautological_constraint":
                                _add_spec(
                                    finding.get("id", "zd"),
                                    "zero-royalty buy (buy_amount=0)",
                                    0,
                                )
                        # LLM-suggested buy_amount variants.
                        for zd in zero_days:
                            variant = zd.get("buy_amount_variant")
                            if variant is not None and int(variant) != 0:
                                _add_spec(
                                    zd.get("finding_id", "zd"),
                                    zd.get("technique", "ai zero-day variant"),
                                    int(variant),
                                )
                    except Exception as spec_exc:
                        logger.warning(f"[HANDLER] Zero-day spec build failed: {spec_exc}")

                # 3) Keep KB payload variants for reference/reporting.
                km = self._get_knowledge_manager()
                kb_variants: list[dict] = []
                if km:
                    for finding in open_findings:
                        vuln_id = finding.get("vuln_id", "")
                        strategies = km.get_exploit_strategies(vuln_id)
                        variants: list[str] = []
                        for strategy in strategies[:3]:
                            for payload in (strategy.get("payloads") or [])[:3]:
                                if payload not in variants:
                                    variants.append(payload)
                        if variants:
                            kb_variants.append({
                                "finding_id": finding.get("id"),
                                "vuln_id": vuln_id,
                                "variants": variants[:5],
                            })

                state.metadata["zero_day_exploits"] = zero_days
                state.metadata["zero_day_specs"] = zero_day_specs
                state.metadata["zeroday"] = kb_variants
                summary.update({
                    "crafted_zero_days": len(zero_days),
                    "executable_zero_day_specs": len(zero_day_specs),
                    "kb_variant_findings": len(kb_variants),
                    "crafting": craft_summary,
                })
                logger.info(
                    f"[HANDLER] Zero-day synthesis: {len(zero_days)} crafted, "
                    f"{len(zero_day_specs)} executable specs, "
                    f"{len(kb_variants)} KB-variant findings"
                )
            except Exception as e:
                logger.error(f"[HANDLER] Zero-day synthesis failed: {e}", exc_info=True)
                summary = {"status": "failed", "error": str(e)}
            state.phase_results["zeroday_synthesis"] = summary
            return summary
        
        # Register all handlers
        self.orchestrator.register_handler("recon", recon_handler)
        self.orchestrator.register_handler("static_analysis", static_analysis_handler)
        self.orchestrator.register_handler("exploit_dev", exploit_dev_handler)
        self.orchestrator.register_handler("docker_launch", docker_launch_handler)
        self.orchestrator.register_handler("dynamic_test", dynamic_test_handler)
        self.orchestrator.register_handler("validation", validation_handler)
        self.orchestrator.register_handler("fp_review", fp_review_handler)
        self.orchestrator.register_handler("reporting", reporting_handler)
        self.orchestrator.register_handler("kb_matching", kb_matching_handler)
        self.orchestrator.register_handler("web_research", web_research_handler)
        self.orchestrator.register_handler("zeroday_synthesis", zeroday_synthesis_handler)
    
    def get_stats(self) -> dict:
        """Get statistics from all subsystems."""
        return {
            "orchestrator": self.orchestrator.get_stats() if self.orchestrator else {},
            "rl_engine": self.rl_engine.get_stats() if self.rl_engine else {},
            "knowledge_graph": self.knowledge_graph.get_stats() if self.knowledge_graph else {},
            "behavioral_analyzer": self.behavioral_analyzer.get_stats() if self.behavioral_analyzer else {},
        }
