"""AI-Powered Security Analyzer Agent.

This is the REAL orchestrator that:
1. Analyzes source code with LLM (not just regex)
2. Launches subagents for specialized analysis
3. Uses Docker to launch the target app
4. Checks the knowledge base for existing exploits
5. Actually tries to exploit vulnerabilities
6. Confirms vulnerabilities with real evidence

Key differences from the old analyzer:
- Uses LLM to understand code semantics, not just pattern matching
- Launches multiple subagents in parallel
- Actually runs the target app in Docker
- Actually tests exploits against the running app
- Confirms vulnerabilities with real HTTP requests/responses
"""

import asyncio
import json
import logging
import re
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Optional

from vos.agents.base import Agent, AgentType, AgentContext, AgentResult, AgentState
from vos.agents.docker_target import DockerTargetManager, DockerTargetInfo
from vos.agents.swarm import AgentSwarm
from vos.knowledge.manager import VulnerabilityKnowledgeManager
from vos.knowledge.cve_database import CVEDatabase
from vos.llm.router import LLMRouter
from vos.tools.registry import ToolRegistry
from vos.tools.executor import ToolExecutor

logger = logging.getLogger(__name__)


class AnalysisPhase(Enum):
    """Phases of the security analysis."""
    CODE_DISCOVERY = "code_discovery"
    AI_ANALYSIS = "ai_analysis"
    KNOWLEDGE_BASE_MATCH = "kb_match"
    EXPLOIT_GENERATION = "exploit_generation"
    DOCKER_LAUNCH = "docker_launch"
    EXPLOITATION = "exploitation"
    CONFIRMATION = "confirmation"
    REPORTING = "reporting"


@dataclass
class CodeChunk:
    """A chunk of source code to analyze."""
    file_path: str
    start_line: int
    end_line: int
    code: str
    language: str
    function_name: Optional[str] = None
    class_name: Optional[str] = None


@dataclass
class VulnerabilityLead:
    """A potential vulnerability discovered during analysis."""
    id: str
    vuln_type: str
    severity: str
    cwe: str
    file_path: str
    line_number: int
    code_snippet: str
    full_function: str
    why_vulnerable: str
    confidence: float
    source: str  # "ai_analysis", "kb_match", "pattern_match"
    kb_vuln_id: Optional[str] = None
    exploit_hypothesis: str = ""
    test_strategy: str = ""


@dataclass
class ExploitAttempt:
    """An attempt to exploit a vulnerability."""
    lead_id: str
    vuln_type: str
    method: str  # HTTP method
    endpoint: str
    payload: str
    headers: dict
    request_data: dict
    response_data: dict
    success: bool
    evidence: str
    confidence: float


@dataclass
class ConfirmedVulnerability:
    """A confirmed vulnerability with full evidence."""
    lead: VulnerabilityLead
    exploit: ExploitAttempt
    confirmation_evidence: list[str]
    severity: str
    cwe: str
    reproduction_steps: list[str]
    full_function_code: str
    http_request: dict
    http_response: dict


_CXX_TEMPLATE_RE = re.compile(r'^\s*template\s*<')
_CXX_CTRL_RE = re.compile(
    r'^\s*(if|for|while|switch|catch|do|else|return|using|typedef|struct|'
    r'class|enum|union|namespace|extern|public|private|protected)\b'
)


def _extract_cxx_function(lines: list[str], idx: int) -> Optional[str]:
    """Brace-matched C/C++ function extraction around a matched line.

    The old regex backward-scan had no C++ patterns: for a match inside
    ``template<typename Stream> void Unserialize(Stream& s_) { ... }`` it
    wandered up to 80 lines and extracted the WRONG neighboring function
    (observed live against firo's addrman.h/bignum.h). This walks back to
    the signature line (skipping declarations ending in ';', control
    statements, and comments), includes an immediately preceding
    ``template<...>`` line, then brace-matches forward to the closing
    brace. Returns None when the match is not inside a C++-style function
    definition (caller falls back to the generic extractor).
    """
    if not (0 <= idx < len(lines)):
        return None
    start = None
    for i in range(idx, max(-1, idx - 8), -1):
        cand = lines[i].strip()
        if not cand or cand.startswith(("//", "/*", "*", "#", "}")):
            continue
        if (
            "(" in cand
            and not cand.endswith(";")
            and not _CXX_CTRL_RE.match(cand)
        ):
            start = i
            break
    if start is None:
        return None
    # Include immediately preceding template<...> line(s).
    head = start
    j = start - 1
    while j >= 0 and _CXX_TEMPLATE_RE.match(lines[j]):
        head = j
        j -= 1
    # Brace-match forward from the signature.
    depth = 0
    opened = False
    for i in range(head, min(len(lines), head + 200)):
        depth += lines[i].count('{') - lines[i].count('}')
        if '{' in lines[i]:
            opened = True
        if opened and depth <= 0:
            extracted = '\n'.join(lines[head:i + 1])
            # The matched line must be inside the extraction.
            return extracted if idx <= i else None
    return None


class AISecurityAnalyzer(Agent):
    """AI-Powered Security Analyzer.
    
    This agent uses LLM to understand code semantics, not just regex patterns.
    It launches the target app in Docker, tests exploits, and confirms vulnerabilities
    with real evidence.
    """

    def __init__(
        self,
        agent_id: str,
        objective: str,
        context: AgentContext,
        target_name: str = "unknown",
        use_docker: bool = True,
        repo_path: Optional[str] = None,
        max_chunks_per_batch: int = 5,
    ):
        super().__init__(agent_id, AgentType.RESEARCH, objective, context)
        self.target_name = target_name
        self.use_docker = use_docker
        self.repo_path = Path(repo_path) if repo_path else Path(context.repository_path)
        self.max_chunks_per_batch = max_chunks_per_batch
        # Bound the expensive LLM pass; pattern analysis still covers every chunk
        self.max_llm_chunks = 8
        # Hard per-call LLM budgets so slow/rate-limited providers can't stall the pipeline
        self.llm_analysis_timeout = 40.0
        self.llm_exploit_timeout = 25.0
        self.docker_error = ""
        
        # LLM Router for AI analysis
        self.llm = LLMRouter()
        
        # Tool system
        self.registry = ToolRegistry()
        self.registry.discover_tools()
        self.executor = ToolExecutor(self.registry)
        
        # Docker target manager
        self.docker_manager = DockerTargetManager(self.executor, self.registry)
        
        # Knowledge base
        self.knowledge = VulnerabilityKnowledgeManager()
        
        # CVE Database (454K CVEs, 45K exploits)
        try:
            self.cve_db = CVEDatabase()
            logger.info(f"[CVE-DB] Initialized with {self.cve_db.get_statistics()}")
        except Exception as e:
            logger.warning(f"[CVE-DB] Failed to initialize: {e}")
            self.cve_db = None
        
        # Swarm manager for parallel agent execution
        self.swarm = AgentSwarm(max_concurrent=5)
        
        # State
        self.target_info: Optional[DockerTargetInfo] = None
        self.code_chunks: list[CodeChunk] = []
        self.leads: list[VulnerabilityLead] = []
        self.exploits: list[ExploitAttempt] = []
        self.confirmed: list[ConfirmedVulnerability] = []
        self.current_phase = AnalysisPhase.CODE_DISCOVERY

    async def execute(self) -> AgentResult:
        """Execute the full AI-powered security analysis pipeline."""
        start_time = time.time()
        
        try:
            logger.info(f"[AI-SECURITY] Starting AI-powered analysis for {self.target_name}")

            # Solana / Anchor targets use a Rust-aware pipeline (static + LLM
            # brain, KB/CVE matching, Anchor PoC generation, localnet execution).
            from vos.agents.solana_tester import is_solana_target
            if is_solana_target(self.repo_path):
                return await self._execute_solana(start_time)
            
            # Phase 1: Code Discovery
            self.current_phase = AnalysisPhase.CODE_DISCOVERY
            logger.info("[PHASE 1] Discovering and chunking source code")
            await self._discover_code()
            logger.info(f"[PHASE 1] Found {len(self.code_chunks)} code chunks")
            
            # Phase 2: AI Analysis
            self.current_phase = AnalysisPhase.AI_ANALYSIS
            logger.info("[PHASE 2] Analyzing code with LLM")
            await self._ai_analysis()
            logger.info(f"[PHASE 2] Found {len(self.leads)} vulnerability leads")
            
            # Phase 3: Knowledge Base Matching
            self.current_phase = AnalysisPhase.KNOWLEDGE_BASE_MATCH
            logger.info("[PHASE 3] Matching against knowledge base")
            await self._kb_matching()
            logger.info(f"[PHASE 3] Matched {sum(1 for l in self.leads if l.kb_vuln_id)} leads to KB")
            
            # Phase 4: Exploit Generation
            self.current_phase = AnalysisPhase.EXPLOIT_GENERATION
            logger.info("[PHASE 4] Generating exploits")
            await self._generate_exploits()
            logger.info(f"[PHASE 4] Generated {len(self.exploits)} exploits")
            
            # Phase 5: Launch Target in Docker
            if self.use_docker:
                self.current_phase = AnalysisPhase.DOCKER_LAUNCH
                logger.info(f"[PHASE 5] Launching {self.target_name} in Docker")
                try:
                    await self._launch_target()
                    if self.target_info:
                        logger.info(f"[PHASE 5] Target ready at {self.target_info.host}:{self.target_info.port}")
                except Exception as e:
                    self.docker_error = str(e)
                    logger.error(f"[PHASE 5] Docker launch failed: {e}")
                    self.target_info = None
            else:
                logger.info("[PHASE 5] Skipping Docker launch")
            
            # Phase 6: Exploitation
            if self.use_docker and self.target_info:
                self.current_phase = AnalysisPhase.EXPLOITATION
                logger.info("[PHASE 6] Testing exploits against live target")
                await self._exploit_targets()
                confirmed = sum(1 for e in self.exploits if e.success)
                logger.info(f"[PHASE 6] Confirmed {confirmed} vulnerabilities")
            else:
                logger.info("[PHASE 6] Skipping exploitation (no Docker target)")
            
            # Phase 7: Confirmation and Reporting
            self.current_phase = AnalysisPhase.REPORTING
            duration = time.time() - start_time
            report = self._generate_report(duration)
            
            return AgentResult(
                success=True,
                output={
                    "report": report,
                    "leads": [asdict(l) for l in self.leads],
                    "exploits": [asdict(e) for e in self.exploits],
                    "confirmed": [asdict(c) for c in self.confirmed],
                    "summary": {
                        "total_leads": len(self.leads),
                        "total_exploits": len(self.exploits),
                        "confirmed": len(self.confirmed),
                        "ai_analyzed": sum(1 for l in self.leads if l.source == "ai_analysis"),
                        "kb_matched": sum(1 for l in self.leads if l.kb_vuln_id),
                    },
                },
                confidence=0.9 if self.confirmed else 0.6,
                evidence=[
                    f"Total leads: {len(self.leads)}",
                    f"Confirmed: {len(self.confirmed)}",
                    f"AI analyzed: {sum(1 for l in self.leads if l.source == 'ai_analysis')}",
                    f"KB matched: {sum(1 for l in self.leads if l.kb_vuln_id)}",
                ],
            )
            
        except Exception as e:
            logger.error(f"[AI-SECURITY] Pipeline failed: {e}", exc_info=True)
            return AgentResult(
                success=False,
                output=None,
                confidence=0.0,
                errors=[str(e)],
            )

        finally:
            await self._cleanup_target()

    async def _execute_solana(self, start_time: float) -> AgentResult:
        """Analyze and exploit a Solana/Anchor target end-to-end.

        Phases: Rust static analysis -> LLM brain -> KB/CVE matching ->
        generated Anchor PoC -> real execution on a local solana-test-validator.
        Returns the same result schema as the web pipeline.
        """
        from vos.agents.solana_tester import (
            analyze_rust_static,
            analyze_rust_with_ai,
            build_solana_exploit_spec,
            lead_kwargs_from_finding,
            run_anchor_poc,
        )

        logger.info(f"[AI-SECURITY] Solana/Anchor pipeline for {self.target_name}")

        # Phase 1: Rust/Anchor static analysis
        static_findings = analyze_rust_static(self.repo_path)
        logger.info(f"[PHASE 1] Rust static analysis found {len(static_findings)} findings")

        # Phase 2: LLM brain over highest-risk instruction chunks
        try:
            ai_findings, ai_summary = await analyze_rust_with_ai(
                self.repo_path,
                llm=self.llm,
                existing_findings=static_findings,
                max_chunks=4,
                timeout=max(self.llm_analysis_timeout, 45.0),
            )
        except Exception as exc:
            ai_findings, ai_summary = [], {"error": str(exc)}
        findings: list[dict] = list(static_findings) + list(ai_findings)
        logger.info(f"[PHASE 2] AI brain added {len(ai_findings)} findings")

        # Build leads (keep original finding dicts keyed by lead id)
        finding_by_lead_id: dict[str, dict] = {}
        lead_queries: dict[str, str] = {}
        for finding in findings:
            lead = VulnerabilityLead(id="", **lead_kwargs_from_finding(finding))
            self._append_lead(lead)
            finding_by_lead_id[lead.id] = finding
            lead_queries[lead.id] = (
                finding.get("kb_query")
                or str(finding.get("vuln_id", "")).replace("_", " ")
            )

        # Phase 3: Knowledge base + CVE database matching
        kb_cache: dict[str, Any] = {}
        cve_cache: dict[str, list[tuple[Any, int]]] = {}
        solana_cves_loaded = False
        solana_cve_hits: list[tuple[Any, int]] = []
        for lead in self.leads:
            query = lead_queries.get(lead.id, lead.vuln_type)
            if query not in kb_cache:
                kb_match = None
                try:
                    hits = self.knowledge.search_vulnerabilities(query)
                    kb_match = hits[0] if hits else None
                except Exception as exc:
                    logger.debug(f"[KB] search failed for {query}: {exc}")
                kb_cache[query] = kb_match
                cve_cache[query] = []
                if self.cve_db:
                    try:
                        for cve in self.cve_db.search_cves(query, limit=3):
                            exploits = self.cve_db.get_exploits_for_cve(cve.cve_id)
                            cve_cache[query].append((cve, len(exploits)))
                    except Exception as exc:
                        logger.debug(f"[CVE-DB] search failed for {query}: {exc}")
            if self.cve_db and not solana_cves_loaded:
                solana_cves_loaded = True
                try:
                    for cve in self.cve_db.search_cves("solana", limit=3):
                        exploits = self.cve_db.get_exploits_for_cve(cve.cve_id)
                        solana_cve_hits.append((cve, len(exploits)))
                except Exception as exc:
                    logger.debug(f"[CVE-DB] solana search failed: {exc}")

            best_match = kb_cache.get(query)
            if best_match:
                lead.kb_vuln_id = best_match.id
                lead.confidence = min(lead.confidence + 0.2, 1.0)
            for cve, exploit_count in (cve_cache.get(query, []) + solana_cve_hits)[:5]:
                lead.exploit_hypothesis += (
                    f" Related CVE: {cve.cve_id} ({exploit_count} exploits)."
                )
        kb_matched = sum(1 for l in self.leads if l.kb_vuln_id)
        logger.info(f"[PHASE 3] Matched {kb_matched} leads to KB")

        # Phase 4: Generate executable Anchor PoCs
        exploit_specs: dict[str, dict] = {}
        leads_by_id = {lead.id: lead for lead in self.leads}
        for lead in self.leads:
            finding = finding_by_lead_id.get(lead.id)
            if not finding:
                continue
            try:
                spec = build_solana_exploit_spec(finding, self.repo_path)
            except Exception as exc:
                logger.warning(f"[EXPLOIT-GEN] PoC generation failed for {lead.vuln_type}: {exc}")
                continue
            if not spec:
                continue
            exploit_specs[lead.id] = spec
            self.exploits.append(ExploitAttempt(
                lead_id=lead.id,
                vuln_type=lead.vuln_type,
                method=spec.get("method", "ANCHOR-TEST"),
                endpoint=spec.get("endpoint", ""),
                payload=spec.get("payload", ""),
                headers=spec.get("headers", {}) or {},
                request_data={
                    "solana": True,
                    "test_file": spec.get("test_filename"),
                    "test_source": spec.get("test_source"),
                },
                response_data={},
                success=False,
                evidence="",
                confidence=lead.confidence,
            ))
        logger.info(f"[PHASE 4] Generated {len(self.exploits)} executable Anchor PoCs")

        # Phase 5/6: Execute PoCs on a local solana-test-validator
        if self.use_docker and exploit_specs:
            artifact_dir = (
                Path(__file__).resolve().parent.parent.parent
                / "reports"
                / "poc"
                / self.context.investigation_id
            )
            for exploit in self.exploits:
                spec = exploit_specs.get(exploit.lead_id)
                lead = leads_by_id.get(exploit.lead_id)
                if not spec or not lead:
                    continue
                logger.info(f"[EXPLOIT] Running Anchor PoC for {lead.vuln_type} ({lead.file_path}:{lead.line_number})")
                try:
                    result = await asyncio.to_thread(
                        run_anchor_poc, self.repo_path, spec, artifact_dir
                    )
                except Exception as exc:
                    exploit.success = False
                    exploit.evidence = f"Solana PoC execution error: {exc}"
                    continue

                exploit.request_data = {
                    "solana": True,
                    "test_file": spec.get("test_filename"),
                    "test_source": spec.get("test_source"),
                    "command": result.get("test_command", ""),
                }
                exploit.response_data = {
                    "status": result.get("status"),
                    "exit_code": result.get("exit_code"),
                    "output_preview": (result.get("output_tail") or "")[-1800:],
                    "poc_evidence": result.get("poc_evidence"),
                    "poc_artifact": result.get("artifact", ""),
                    "duration_seconds": result.get("duration_seconds"),
                }
                if result.get("confirmed"):
                    evidence_list = result.get("evidence", []) or ["PoC test passed on localnet"]
                    exploit.success = True
                    exploit.confidence = 0.97
                    exploit.evidence = "; ".join(str(e) for e in evidence_list)
                    self.confirmed.append(ConfirmedVulnerability(
                        lead=lead,
                        exploit=exploit,
                        confirmation_evidence=[str(e) for e in evidence_list],
                        severity=lead.severity,
                        cwe=lead.cwe,
                        reproduction_steps=[
                            f"1. Locate vulnerable code: {lead.file_path}:{lead.line_number}",
                            f"2. Vulnerable code: {lead.code_snippet[:200] if lead.code_snippet else 'N/A'}",
                            "3. Build Anchor programs: anchor build",
                            f"4. Run PoC test on local solana-test-validator: {result.get('test_command', '')}",
                            f"5. Evidence: {exploit.evidence}",
                        ],
                        full_function_code=lead.full_function,
                        http_request=exploit.request_data,
                        http_response=exploit.response_data,
                    ))
                    logger.info(
                        f"[CONFIRMED] {lead.vuln_type} in {Path(lead.file_path).name}:{lead.line_number} - "
                        f"{exploit.evidence}"
                    )
                elif result.get("status") == "error":
                    exploit.success = False
                    exploit.evidence = result.get("error") or "Solana PoC execution failed"
                    logger.warning(f"[NOT CONFIRMED] {lead.vuln_type}: {exploit.evidence}")
                else:
                    exploit.success = False
                    exploit.evidence = "; ".join(
                        result.get("evidence", []) or ["PoC test did not confirm exploitation"]
                    )
                    logger.info(f"[NOT CONFIRMED] {lead.vuln_type}: {exploit.evidence}")

        # Phase 7: Report
        duration = time.time() - start_time
        report = self._generate_report(duration)
        report["solana"] = True
        report["ai_analysis"] = ai_summary
        return AgentResult(
            success=True,
            output={
                "report": report,
                "leads": [asdict(l) for l in self.leads],
                "exploits": [asdict(e) for e in self.exploits],
                "confirmed": [asdict(c) for c in self.confirmed],
                "summary": {
                    "total_leads": len(self.leads),
                    "total_exploits": len(self.exploits),
                    "confirmed": len(self.confirmed),
                    "ai_analyzed": sum(1 for l in self.leads if l.source == "ai_analysis"),
                    "kb_matched": kb_matched,
                    "solana": True,
                },
            },
            confidence=0.9 if self.confirmed else 0.6,
            evidence=[
                f"Total leads: {len(self.leads)}",
                f"Executable PoCs: {len(self.exploits)}",
                f"Confirmed: {len(self.confirmed)}",
                f"AI analyzed: {sum(1 for l in self.leads if l.source == 'ai_analysis')}",
                f"KB matched: {kb_matched}",
                f"Target: {self.target_name}",
            ],
        )

    async def _cleanup_target(self):
        """Stop the launched Docker target so containers never leak."""
        if not self.target_info:
            return
        try:
            container_name = self.target_info.container_name
            self.docker_manager.stop_target(container_name)
            logger.info(f"[CLEANUP] Stopped target container {container_name}")
        except Exception as e:
            logger.warning(f"[CLEANUP] Failed to stop target: {e}")
        finally:
            self.target_info = None

    # Directories that never contain relevant application code
    SKIP_DIRS = {
        "node_modules", ".git", "dist", "build", "coverage", ".next",
        "vendor", "__pycache__", "venv", ".venv", "bower_components",
        "e2e", "cypress", "assets", "static",
    }
    SOURCE_EXTENSIONS = {
        '.py', '.js', '.ts', '.jsx', '.tsx', '.java', '.php', '.rb',
        '.go', '.c', '.cpp', '.rs', '.mjs', '.cjs',
    }
    # Raised cap: full-repo coverage on 8GB-RAM hosts. Files >2MB, vendored
    # and test dirs are skipped during discovery, and the pattern prefilter
    # gates LLM spend — so breadth costs local CPU only, not tokens.
    MAX_FILES = 400

    def _score_source_file(self, file_path: Path) -> int:
        """Lower score = higher priority for security analysis."""
        rel = str(file_path).lower()
        name = file_path.name.lower()
        parts_lower = [p.lower() for p in file_path.parts]
        score = 50
        for token in ("routes/", "/routes/", "controllers/", "controller/", "api/", "/api/", "handlers/", "handler/"):
            if token in rel:
                score -= 25
                break
        for token in ("auth", "login", "session", "user", "admin", "upload", "search",
                      "query", "exec", "command", "server", "app"):
            if token in name:
                score -= 10
                break
        if name in ("app.ts", "app.js", "server.ts", "server.js", "index.ts",
                    "index.js", "main.py", "app.py"):
            score -= 15
        if any(part in {"test", "tests", "__tests__", "spec", "specs"} for part in parts_lower):
            score += 40
        if any(tok in name for tok in ("test", "spec", ".min.")):
            score += 40
        if any(part in {"data", "lib", "libs", "public", "frontend"} for part in parts_lower):
            score += 15
        # Crypto-node / systems attack surface (Bitcoin-family codebases, RPC
        # services): surface code ranks above docs and vendored libraries, so
        # the discovery cap spends its budget on real target logic.
        surface_tokens = (
            "rpc", "wallet", "protocol", "serial", "transaction", "consensus",
            "validat", "miner", "pow", "key", "crypto", "script", "arith",
            "base58", "bip", "masternode", "llmq", "addrman", "main",
        )
        hits = sum(1 for tok in surface_tokens if tok in rel or tok in name)
        score -= min(hits * 6, 24)
        if any(
            part in {
                "doc", "docs", "contrib", "share", "cmake", "depends", "bench",
                "secp256k1", "univalue", "leveldb", "crc32c", "fastcsv",
                "tinyformat", "utplist", "qa", "ci", "build-aux",
                "maintainer-tools", "snap",
            }
            for part in parts_lower
        ):
            score += 25
        return score

    async def _discover_code(self):
        """Discover and chunk source code, prioritizing security-relevant files."""
        source_files: list[Path] = []
        for file_path in self.repo_path.rglob("*"):
            try:
                if not file_path.is_file():
                    continue
                if file_path.suffix.lower() not in self.SOURCE_EXTENSIONS:
                    continue
                if any(part in self.SKIP_DIRS for part in file_path.parts):
                    continue
                if ".min." in file_path.name.lower():
                    continue
                if file_path.stat().st_size > 2_000_000:
                    continue
                source_files.append(file_path)
            except OSError:
                continue

        # Prioritize routes/controllers/auth code instead of taking arbitrary files
        source_files.sort(key=lambda p: (self._score_source_file(p), str(p)))
        logger.info(f"[DISCOVERY] Found {len(source_files)} source files (prioritized)")

        selected = source_files[:self.MAX_FILES]
        preview = [str(p.relative_to(self.repo_path)) for p in selected[:8]]
        logger.info(f"[DISCOVERY] Analyzing top {len(selected)} files: {preview}")

        # Chunk each file
        for file_path in selected:
            try:
                content = file_path.read_text(encoding='utf-8', errors='ignore')
                lines = content.split('\n')
                language = self._detect_language(file_path)

                chunk_size = 100
                for i in range(0, len(lines), chunk_size):
                    chunk_lines = lines[i:i + chunk_size]
                    chunk = CodeChunk(
                        file_path=str(file_path),
                        start_line=i + 1,
                        end_line=min(i + chunk_size, len(lines)),
                        code='\n'.join(chunk_lines),
                        language=language,
                    )
                    self.code_chunks.append(chunk)

            except Exception as e:
                logger.warning(f"[DISCOVERY] Error reading {file_path}: {e}")

    def _detect_language(self, file_path: Path) -> str:
        """Detect programming language from file extension."""
        ext = file_path.suffix.lower()
        lang_map = {
            '.py': 'python',
            '.js': 'javascript',
            '.ts': 'typescript',
            '.java': 'java',
            '.php': 'php',
            '.rb': 'ruby',
            '.go': 'go',
            '.c': 'c',
            '.cpp': 'cpp',
            '.rs': 'rust',
        }
        return lang_map.get(ext, 'unknown')

    @staticmethod
    def _response_text(response: Any) -> str:
        """Extract text from an LLMResponse or raw string."""
        if response is None:
            return ""
        content = getattr(response, "content", None)
        return content if isinstance(content, str) else str(response)

    def _append_lead(self, lead: VulnerabilityLead) -> None:
        """Append a lead with a unique ID."""
        lead.id = f"lead_{len(self.leads)}"
        self.leads.append(lead)

    async def _ai_analysis(self):
        """Analyze code chunks with fast pattern prefilter + bounded LLM deep pass."""
        logger.info(f"[AI-ANALYSIS] Pattern-scanning {len(self.code_chunks)} chunks")
        seen_keys: set[tuple[str, str]] = set()
        suspicious_chunks: list[CodeChunk] = []

        for chunk in self.code_chunks:
            leads = self._pattern_match(chunk)
            if leads:
                suspicious_chunks.append(chunk)
                for lead in leads:
                    key = (lead.vuln_type, lead.file_path)
                    if key in seen_keys:
                        continue
                    seen_keys.add(key)
                    self._append_lead(lead)

        logger.info(
            f"[AI-ANALYSIS] Pattern scan found {len(self.leads)} leads "
            f"in {len(suspicious_chunks)} suspicious chunks"
        )

        llm_candidates = suspicious_chunks[:self.max_llm_chunks]
        if not llm_candidates:
            llm_candidates = self.code_chunks[:self.max_llm_chunks]
        if not llm_candidates:
            return

        logger.info(f"[AI-ANALYSIS] Running bounded LLM analysis on {len(llm_candidates)} chunks")

        async def analyze_one(chunk: CodeChunk):
            try:
                prompt = self._build_analysis_prompt(chunk)
                response = await asyncio.wait_for(
                    # Structured JSON analysis needs room beyond the
                    # provider's reasoning-model floor (truncation kills parse).
                    self.llm.generate(prompt, max_tokens=8192),
                    timeout=self.llm_analysis_timeout,
                )
                text = self._response_text(response)
                return chunk, self._parse_ai_response(text, chunk)
            except asyncio.TimeoutError:
                logger.warning(
                    f"[AI-ANALYSIS] LLM timed out after {self.llm_analysis_timeout:.0f}s "
                    f"for {chunk.file_path}; keeping pattern-based leads"
                )
                return chunk, []
            except Exception as e:
                logger.warning(f"[AI-ANALYSIS] LLM error for {chunk.file_path}: {e}")
                return chunk, []

        for i in range(0, len(llm_candidates), self.max_chunks_per_batch):
            batch = llm_candidates[i:i + self.max_chunks_per_batch]
            results = await asyncio.gather(*(analyze_one(chunk) for chunk in batch))
            for _chunk, leads in results:
                for lead in leads:
                    key = (lead.vuln_type, lead.file_path)
                    if key in seen_keys:
                        continue
                    seen_keys.add(key)
                    self._append_lead(lead)

    def _build_analysis_prompt(self, chunk: CodeChunk) -> str:
        """Build a prompt for LLM analysis."""
        return f"""Analyze this {chunk.language} code for security vulnerabilities.

File: {chunk.file_path}
Lines: {chunk.start_line}-{chunk.end_line}

```{chunk.language}
{chunk.code}
```

Identify any security vulnerabilities in this code. For each vulnerability found, provide:
1. Vulnerability type (e.g., SQL Injection, XSS, Command Injection, etc.)
2. Severity (critical, high, medium, low)
3. CWE ID
4. Why it's vulnerable
5. The exact code that's vulnerable
6. How it could be exploited

Be thorough and consider both obvious and subtle vulnerabilities. If you find no vulnerabilities, say so explicitly."""

    VULN_LINE_KEYWORDS = {
        'sql injection': ['query(', 'select ', 'sequelize', 'execute('],
        'command injection': ['exec(', 'execsync', 'spawn(', 'child_process', 'os.system', 'subprocess'],
        'xss': ['innerhtml', 'document.write', '.html(', 'dangerouslysetinnerhtml'],
        'path traversal': ['../', 'readfile', 'sendfile'],
        'unsafe deserialization': ['pickle.loads', 'yaml.load', 'unserialize', 'node-serialize'],
        'ssrf': ['requests.get', 'fetch(', 'axios.'],
    }

    def _parse_ai_response(self, response: str, chunk: CodeChunk) -> list[VulnerabilityLead]:
        """Parse LLM response for vulnerabilities."""
        leads = []
        if not response:
            return leads

        response_lower = response.lower()
        # Respect explicit negative conclusions from the model
        if (re.search(r"\b(no|not any|zero)\s+(security\s+)?vulnerabilit", response_lower)
                or 'no issues found' in response_lower
                or 'no exploitable' in response_lower):
            return leads

        # Require a concrete finding cue instead of echoing a vulnerability list
        if not re.search(r"(vulnerab\w*|finding|issue|exploit\w*)\s*[:\-]|^\s*\d+[\.\)]\s+", response_lower, re.M):
            return leads

        vuln_types = [
            'sql injection', 'xss', 'command injection', 'path traversal',
            'file inclusion', 'deserialization', 'ssrf', 'idor',
            'broken authentication', 'jwt', 'race condition',
        ]

        severity = 'medium'
        if 'critical' in response_lower:
            severity = 'critical'
        elif 'high' in response_lower:
            severity = 'high'
        elif 'low' in response_lower:
            severity = 'low'

        for vuln_type in vuln_types:
            if vuln_type not in response_lower:
                continue

            line_number = chunk.start_line
            line_match = re.search(r"lines?\s*[:#]?\s*(\d+)", response_lower)
            if line_match:
                candidate = int(line_match.group(1))
                if chunk.start_line <= candidate <= chunk.end_line:
                    line_number = candidate
            elif vuln_type in self.VULN_LINE_KEYWORDS:
                code_lines = chunk.code.split('\n')
                for keyword in self.VULN_LINE_KEYWORDS[vuln_type]:
                    found = next(
                        (i for i, line in enumerate(code_lines) if keyword in line.lower()),
                        None,
                    )
                    if found is not None:
                        line_number = chunk.start_line + found
                        break

            lead = VulnerabilityLead(
                id="",
                vuln_type=vuln_type,
                severity=severity,
                cwe=self._guess_cwe(vuln_type),
                file_path=chunk.file_path,
                line_number=line_number,
                code_snippet=self._snippet_around(chunk, line_number),
                full_function=self._extract_function_from_chunk(chunk, line_number),
                why_vulnerable=response[:1000],
                confidence=0.8,
                source="ai_analysis",
                exploit_hypothesis=f"Potential {vuln_type} vulnerability",
                test_strategy=f"Test for {vuln_type} exploitation",
            )
            leads.append(lead)

        return leads

    def _guess_cwe(self, vuln_type: str) -> str:
        """Guess CWE ID from vulnerability type."""
        cwe_map = {
            'sql injection': 'CWE-89',
            'xss': 'CWE-79',
            'command injection': 'CWE-78',
            'path traversal': 'CWE-22',
            'file inclusion': 'CWE-98',
            'deserialization': 'CWE-502',
            'ssrf': 'CWE-918',
            'idor': 'CWE-639',
            'broken authentication': 'CWE-287',
            'jwt': 'CWE-347',
            'race condition': 'CWE-362',
            'cpp memory safety': 'CWE-120',
            'format string': 'CWE-134',
            'untrusted numeric parsing': 'CWE-190',
            'hardcoded secret': 'CWE-798',
        }
        return cwe_map.get(vuln_type.lower(), 'CWE-20')

    PATTERN_SETS = {
        'sql injection': [
            r'query\([^\n]*\+[^\n]*\)',
            r'query\([^\n]*%[^\n]*\)',
            r'execute\([^\n]*\+[^\n]*\)',
            r'query\([^)]*\$\{[^}]*\}',
            r'sequelize\.query\(',
            r'query\(\s*`[^`]*\$\{',
            r'select[^\n]*from[^\n]*where[^\n]*(\+|\$\{)',
        ],
        'command injection': [
            r'exec\s*\(',
            r'execsync\s*\(',
            r'os\.system',
            r'subprocess',
            r'child_process',
            r'spawn\s*\(',
        ],
        'xss': [
            r'innerhtml',
            r'document\.write',
            r'\.html\([^\n]*req\.',
            r'dangerouslysetinnerhtml',
        ],
        'path traversal': [
            r'\.\./',
            r'file[^\n]*\+[^\n]*req\.',
            r'readfile[^\n]*\+[^\n]*req\.',
        ],
        'unsafe deserialization': [
            r'pickle\.loads',
            r'yaml\.load\s*\(',
            r'unserialize\s*\(',
            r'node-serialize',
        ],
        'ssrf': [
            r'requests\.get\([^\n]*(req\.|request\.)',
            r'fetch\(\s*(req\.|request\.)',
            r'axios\.(get|post)\([^\n]*(req\.|request\.)',
        ],
        # --- C/C++ systems pack: prefilter candidates for the LLM deep pass.
        # These are triage signals, not verdicts — reasoning decides relevance.
        'cpp memory safety': [
            r'\bstrcpy\s*\(',
            r'\bstrcat\s*\(',
            r'\bsprintf\s*\(',
            r'\bvsprintf\s*\(',
            r'\balloca\s*\(',
            r'\bmemcpy\s*\([^;\n]*\b(len|size|length|n)\w*\b[^;\n]*\)',
        ],
        'format string': [
            r'\b(w?printf|vprintf)\s*\(\s*[a-zA-Z_][\w.\[>\-]*\s*\)',
        ],
        'untrusted numeric parsing': [
            r'\b(atoi|atol|atoll|strtoul|strtol|strtoll)\s*\(',
        ],
        'hardcoded secret': [
            r'(private[_ ]?key|secret[_ ]?key|passphrase|master[_ ]?key)'
            r'\s*[=:]\s*["\'][^"\']{8,}["\']',
        ],
    }
    VULN_SEVERITY = {
        'sql injection': 'high',
        'command injection': 'critical',
        'xss': 'medium',
        'path traversal': 'medium',
        'unsafe deserialization': 'high',
        'ssrf': 'high',
        'cpp memory safety': 'high',
        'format string': 'high',
        'untrusted numeric parsing': 'medium',
        'hardcoded secret': 'high',
    }

    def _pattern_match(self, chunk: CodeChunk) -> list[VulnerabilityLead]:
        """Fast pattern matching (fallback and prefilter for LLM analysis)."""
        leads = []
        code_lines = chunk.code.split('\n')

        for vuln_type, vuln_patterns in self.PATTERN_SETS.items():
            for pattern in vuln_patterns:
                try:
                    match = re.search(pattern, chunk.code, re.IGNORECASE | re.MULTILINE)
                except re.error:
                    continue
                if not match:
                    continue

                line_number = chunk.start_line + chunk.code[:match.start()].count('\n')
                idx = line_number - chunk.start_line
                line_text = code_lines[idx] if 0 <= idx < len(code_lines) else ''
                # Ignore import/include paths for path traversal noise
                if vuln_type == 'path traversal' and re.match(r'\s*(import|require|from)\b', line_text, re.IGNORECASE):
                    continue

                lead = VulnerabilityLead(
                    id="",
                    vuln_type=vuln_type,
                    severity=self.VULN_SEVERITY.get(vuln_type, 'medium'),
                    cwe=self._guess_cwe(vuln_type),
                    file_path=chunk.file_path,
                    line_number=line_number,
                    code_snippet=self._snippet_around(chunk, line_number),
                    full_function=self._extract_function_from_chunk(chunk, line_number),
                    why_vulnerable=f"Source pattern match ({pattern}) indicates {vuln_type} risk",
                    confidence=0.55,
                    source="pattern_match",
                    exploit_hypothesis=f"Potential {vuln_type} at {chunk.file_path}:{line_number}",
                    test_strategy=f"Test for {vuln_type} against reachable endpoint",
                )
                leads.append(lead)
                break

        return leads

    @staticmethod
    def _snippet_around(chunk: CodeChunk, line_number: int, radius: int = 3) -> str:
        """Return the code lines surrounding a finding."""
        lines = chunk.code.split('\n')
        idx = max(0, min(line_number - chunk.start_line, len(lines) - 1))
        start = max(0, idx - radius)
        end = min(len(lines), idx + radius + 1)
        return '\n'.join(lines[start:end])

    @staticmethod
    def _extract_function_from_chunk(chunk: CodeChunk, line_number: int) -> str:
        """Extract the enclosing function body from the chunk.

        C/C++ definitions get brace-matched extraction (templates, signature
        lines without a trailing brace, statement bodies); everything else
        falls back to the original regex backward-scan.
        """
        lines = chunk.code.split('\n')
        idx = max(0, min(line_number - chunk.start_line, len(lines) - 1))
        cxx = _extract_cxx_function(lines, idx)
        if cxx:
            return cxx
        start = idx
        func_re = re.compile(
            r'\b(function\s+\w+|def\s+\w+|const\s+\w+\s*=|let\s+\w+\s*=|'
            r'export\s+(async\s+)?function|class\s+\w+|=>\s*\{)'
        )
        for i in range(idx, max(-1, idx - 80), -1):
            if func_re.search(lines[i]):
                start = i
                break
        depth = 0
        end = idx
        for i in range(start, min(len(lines), start + 120)):
            depth += lines[i].count('{') - lines[i].count('}')
            end = i
            if depth <= 0 and i > start:
                break
        return '\n'.join(lines[start:end + 1])

    @staticmethod
    def _vuln_key(vuln_type: str) -> str:
        """Map analyzer vuln type labels to the shared exploit-template keys."""
        vt = (vuln_type or "").lower()
        mapping = {
            "sql injection": "sql_injection",
            "sql_injection": "sql_injection",
            "command injection": "command_injection",
            "command_injection": "command_injection",
            "xss": "xss",
            "path traversal": "path_traversal",
            "path_traversal": "path_traversal",
            "unsafe deserialization": "unsafe_deserialization",
            "unsafe_deserialization": "unsafe_deserialization",
            "ssrf": "ssrf",
            "idor": "idor",
            "broken authentication": "broken_auth",
            "jwt": "jwt_flaws",
        }
        for key, value in mapping.items():
            if key in vt:
                return value
        return vt.replace(" ", "_")

    async def _kb_matching(self):
        """Match leads against knowledge base and CVE database (cached per vuln type)."""
        kb_cache: dict[str, Any] = {}
        cve_cache: dict[str, list[tuple[Any, int]]] = {}

        for lead in self.leads:
            vt = lead.vuln_type
            if vt not in kb_cache:
                matches = self.knowledge.search_vulnerabilities(vt)
                kb_cache[vt] = matches[0] if matches else None

                cve_cache[vt] = []
                if self.cve_db:
                    try:
                        cves = self.cve_db.search_cves(vt, limit=3)
                        for cve in cves:
                            exploits = self.cve_db.get_exploits_for_cve(cve.cve_id)
                            cve_cache[vt].append((cve, len(exploits)))
                        if cves:
                            logger.info(f"[CVE-DB] Found {len(cves)} related CVEs for {vt}")
                    except Exception as e:
                        logger.warning(f"[CVE-DB] Error searching {vt}: {e}")

            best_match = kb_cache[vt]
            if best_match:
                lead.kb_vuln_id = best_match.id
                lead.confidence = min(lead.confidence + 0.2, 1.0)

            for cve, exploit_count in cve_cache.get(vt, []):
                lead.exploit_hypothesis += f" Related CVE: {cve.cve_id} ({exploit_count} exploits)."

    def _heuristic_exploit(self, lead: VulnerabilityLead) -> Optional[ExploitAttempt]:
        """Build a file-aware exploit attempt from the shared exploit templates."""
        try:
            from vos.agents.integrated_tester import generate_exploit_for_vuln
        except Exception as e:
            logger.warning(f"[EXPLOIT-GEN] Could not import exploit templates: {e}")
            return None

        vuln_key = self._vuln_key(lead.vuln_type)
        config = generate_exploit_for_vuln(
            vuln_key,
            lead.vuln_type,
            lead.full_function or lead.code_snippet,
            file_path=lead.file_path,
        )
        if not config or not config.get("endpoint"):
            return None
        return ExploitAttempt(
            lead_id=lead.id,
            vuln_type=lead.vuln_type,
            method=config.get("method", "GET"),
            endpoint=config.get("endpoint", "/"),
            payload=config.get("payload", ""),
            headers=config.get("headers", {}) or {},
            request_data={},
            response_data={},
            success=False,
            evidence="",
            confidence=lead.confidence,
        )

    async def _generate_exploits(self):
        """Generate exploits for each lead using templates, bounded swarm, and LLM fallback."""
        logger.info(f"[EXPLOIT-GEN] Generating exploits for {len(self.leads)} leads")

        # Bounded swarm enrichment (cannot stall the pipeline)
        objectives = [
            {
                "type": "exploit_dev",
                "objective": f"Generate exploit for {lead.vuln_type} in {lead.file_path}:{lead.line_number}",
            }
            for lead in self.leads[:10]
        ]
        if objectives:
            try:
                swarm_results = await asyncio.wait_for(
                    self.swarm.launch_swarm(
                        investigation_id=self.context.investigation_id,
                        repository_path=str(self.repo_path),
                        objectives=objectives,
                    ),
                    timeout=30,
                )
                logger.info(f"[EXPLOIT-GEN] Swarm generated {len(swarm_results)} exploit strategies")
            except Exception as e:
                logger.warning(f"[EXPLOIT-GEN] Swarm skipped: {e}")

        # Deterministic file-aware exploits first (fast and reliable)
        llm_queue: list[VulnerabilityLead] = []
        for lead in self.leads:
            exploit = self._heuristic_exploit(lead)
            if exploit:
                self.exploits.append(exploit)
            else:
                llm_queue.append(lead)

        # LLM-generated exploits only for leads without a template (bounded + parallel)
        if llm_queue:
            async def exploit_one(lead: VulnerabilityLead):
                try:
                    response = await asyncio.wait_for(
                        self.llm.generate(
                            self._build_exploit_prompt(lead), max_tokens=8192
                        ),
                        timeout=self.llm_exploit_timeout,
                    )
                    exploit = self._parse_exploit(self._response_text(response), lead)
                    if exploit:
                        return exploit
                except asyncio.TimeoutError:
                    logger.warning(
                        f"[EXPLOIT-GEN] LLM timed out after {self.llm_exploit_timeout:.0f}s "
                        f"for {lead.vuln_type}; using heuristic template"
                    )
                except Exception as e:
                    logger.warning(f"[EXPLOIT-GEN] LLM error for {lead.vuln_type}: {e}")
                return self._generic_exploit(lead)

            try:
                generated = await asyncio.gather(*(exploit_one(lead) for lead in llm_queue[:5]))
                for exploit in generated:
                    if exploit:
                        self.exploits.append(exploit)
            except Exception as e:
                logger.warning(f"[EXPLOIT-GEN] LLM batch failed: {e}")

    def _build_exploit_prompt(self, lead: VulnerabilityLead) -> str:
        """Build prompt for exploit generation."""
        return f"""Generate an exploit payload for this vulnerability:

Type: {lead.vuln_type}
File: {lead.file_path}
Code:
```
{lead.code_snippet}
```

Provide:
1. HTTP method (GET, POST, etc.)
2. Endpoint path
3. Payload
4. Headers (if needed)
5. Explanation of how this exploit works

Format as JSON:
{{
    "method": "POST",
    "endpoint": "/api/endpoint",
    "payload": "payload here",
    "headers": {{"Content-Type": "application/json"}},
    "explanation": "how it works"
}}"""

    def _parse_exploit(self, response: str, lead: VulnerabilityLead) -> Optional[ExploitAttempt]:
        """Parse exploit from LLM response."""
        try:
            json_match = re.search(r'\{.*\}', response, re.DOTALL)
            if json_match:
                data = json.loads(json_match.group())
                method = str(data.get('method', 'GET')).upper()
                endpoint = data.get('endpoint', '/')
                if not endpoint or endpoint == '/':
                    # Without a concrete endpoint an HTTP test is meaningless
                    return None
                return ExploitAttempt(
                    lead_id=lead.id,
                    vuln_type=lead.vuln_type,
                    method=method,
                    endpoint=endpoint,
                    payload=data.get('payload', ''),
                    headers=data.get('headers', {}) or {},
                    request_data={},
                    response_data={},
                    success=False,
                    evidence="",
                    confidence=lead.confidence,
                )
        except (ValueError, TypeError, AttributeError) as e:
            logger.debug(f"[EXPLOIT-GEN] Could not parse LLM exploit JSON: {e}")

        return None

    def _generic_exploit(self, lead: VulnerabilityLead) -> Optional[ExploitAttempt]:
        """Fallback exploit attempt for leads without a dedicated template."""
        return self._heuristic_exploit(lead)

    async def _launch_target(self):
        """Launch the target application in Docker."""
        # Check if we have a known Docker image
        from vos.agents.docker_target import KNOWN_TARGET_IMAGES
        
        logger.info(f"[DOCKER] Target name: '{self.target_name}'")
        logger.info(f"[DOCKER] Known targets: {list(KNOWN_TARGET_IMAGES.keys())}")
        
        # For juice-shop and other known targets, ALWAYS use the known image
        # Building from source often fails due to dependency issues
        if self.target_name in KNOWN_TARGET_IMAGES:
            logger.info(f"[DOCKER] ✓ Found known target: {self.target_name}")
            logger.info(f"[DOCKER] Using pre-built image: {KNOWN_TARGET_IMAGES[self.target_name]['image']}")
            self.target_info = await self.docker_manager.launch_known_target(
                target_name=self.target_name,
            )
        else:
            # Try to build from source
            logger.info(f"[DOCKER] ✗ Unknown target '{self.target_name}', building from source")
            logger.info(f"[DOCKER] Source path: {self.repo_path}")
            self.target_info = await self.docker_manager.launch_from_source(
                repo_path=self.repo_path,
                language="nodejs",  # Default, could be detected
                port=3000,
            )
        
        if not self.target_info:
            raise RuntimeError(f"Failed to launch target {self.target_name}")

    # Tokens too generic to prove an endpoint belongs to a given source file
    _GENERIC_ROUTE_TOKENS = {
        "routes", "route", "rest", "api", "src", "app", "index", "main",
        "server", "handler", "handlers", "controller", "controllers",
        "view", "views", "page", "pages", "lib", "utils", "util", "user",
        "users", "frontend", "backend", "public", "static", "assets",
    }

    @classmethod
    def _endpoint_matches_lead(cls, endpoint: str, lead) -> bool:
        """Return True if an exploit endpoint plausibly belongs to the lead's source file.

        This prevents an exploit succeeding against one route (e.g. /rest/user/login)
        from being mis-attributed as confirmation of an unrelated source finding.
        """
        raw_path = str(getattr(lead, "file_path", "") or "")
        if not raw_path:
            return True
        file_path = Path(raw_path)
        hint = f"{file_path.stem} {file_path.parent.name}".lower()
        file_tokens = {
            t for t in re.findall(r"[a-z0-9]+", hint)
            if len(t) >= 4 and t not in cls._GENERIC_ROUTE_TOKENS
        }
        ep_tokens = {
            t for t in re.findall(r"[a-z0-9]+", (endpoint or "").lower())
            if len(t) >= 4 and t not in cls._GENERIC_ROUTE_TOKENS
        }
        for ft in file_tokens:
            for et in ep_tokens:
                if ft == et or (len(ft) >= 4 and len(et) >= 4 and (ft.startswith(et) or et.startswith(ft))):
                    return True
        return False

    async def _exploit_targets(self):
        """Test exploits against the live target with real HTTP requests."""
        if not self.target_info:
            return

        from vos.agents.integrated_tester import generate_exploit_for_vuln

        base_url = f"http://{self.target_info.host}:{self.target_info.port}"
        exploit_cache: dict[tuple, dict] = {}
        leads_by_id = {lead.id: lead for lead in self.leads}

        def run_curl(vuln_key: str, method: str, endpoint: str, payload: str, headers: dict) -> dict:
            key = (
                vuln_key,
                (method or "GET").upper(),
                endpoint or "/",
                payload or "",
                json.dumps(headers or {}, sort_keys=True),
            )
            if key not in exploit_cache:
                exploit_cache[key] = self.docker_manager.execute_curl_exploit(
                    target=self.target_info,
                    vuln_id=vuln_key,
                    payload=payload,
                    method=method,
                    path=endpoint,
                    extra_headers=headers or {},
                )
            return exploit_cache[key]

        for exploit in self.exploits:
            lead = leads_by_id.get(exploit.lead_id)
            if not lead:
                continue
            vuln_key = self._vuln_key(lead.vuln_type)
            if not self._endpoint_matches_lead(exploit.endpoint, lead):
                logger.info(
                    f"[SKIP] {lead.vuln_type} lead in {Path(lead.file_path).name} does not map to "
                    f"{exploit.method} {exploit.endpoint}"
                )
                exploit.success = False
                exploit.evidence = "Skipped: endpoint does not match finding source file"
                continue
            logger.info(f"[EXPLOIT] Testing {exploit.vuln_type} at {exploit.method} {exploit.endpoint}")

            try:
                response = run_curl(vuln_key, exploit.method, exploit.endpoint, exploit.payload, exploit.headers)
                analysis = response.get("analysis", {}) or {}
                chosen = None

                if analysis.get("exploited"):
                    chosen = (
                        exploit.method, exploit.endpoint, exploit.payload,
                        exploit.headers, response, analysis,
                    )
                else:
                    # Try alternative exploits from the file-aware template
                    config = generate_exploit_for_vuln(
                        vuln_key,
                        lead.vuln_type,
                        lead.full_function or lead.code_snippet,
                        file_path=lead.file_path,
                    )
                    for alt in config.get("alt_exploits", []):
                        alt_endpoint = alt.get("endpoint", "/")
                        if not self._endpoint_matches_lead(alt_endpoint, lead):
                            continue
                        alt_response = run_curl(
                            vuln_key,
                            alt.get("method", "GET"),
                            alt.get("endpoint", "/"),
                            alt.get("payload", ""),
                            alt.get("headers", {}) or {},
                        )
                        alt_analysis = alt_response.get("analysis", {}) or {}
                        if alt_analysis.get("exploited"):
                            chosen = (
                                alt.get("method", "GET"),
                                alt.get("endpoint", "/"),
                                alt.get("payload", ""),
                                alt.get("headers", {}) or {},
                                alt_response,
                                alt_analysis,
                            )
                            break

                if chosen:
                    method, endpoint, payload, headers, response, analysis = chosen
                    exploit.method = method
                    exploit.endpoint = endpoint
                    exploit.payload = payload
                    exploit.headers = headers
                    exploit.success = True
                    exploit.confidence = analysis.get("confidence", 0.8)
                    evidence_list = analysis.get("evidence", []) or ["Exploitation confirmed"]
                    exploit.evidence = "; ".join(str(e) for e in evidence_list)
                    exploit.request_data = {
                        "method": method,
                        "url": response.get("url", f"{base_url}{endpoint}"),
                        "headers": headers,
                        "data": payload,
                    }
                    exploit.response_data = {
                        "status_code": response.get("status_code", 0),
                        "body": (response.get("body", "") or "")[:2000],
                        "url": response.get("url", ""),
                    }
                    self.confirmed.append(ConfirmedVulnerability(
                        lead=lead,
                        exploit=exploit,
                        confirmation_evidence=[str(e) for e in evidence_list],
                        severity=lead.severity,
                        cwe=lead.cwe,
                        reproduction_steps=[
                            f"1. Locate vulnerable code: {lead.file_path}:{lead.line_number}",
                            f"2. Vulnerable code: {lead.code_snippet[:200] if lead.code_snippet else 'N/A'}",
                            f"3. Send {method} request to {base_url}{endpoint}",
                            f"4. Payload: {payload}",
                            f"5. Evidence: {exploit.evidence}",
                        ],
                        full_function_code=lead.full_function,
                        http_request=exploit.request_data,
                        http_response=exploit.response_data,
                    ))
                    logger.info(
                        f"[CONFIRMED] {lead.vuln_type} in {Path(lead.file_path).name}:{lead.line_number} - "
                        f"{exploit.evidence}"
                    )
                else:
                    exploit.success = False
                    exploit.evidence = "No exploitation indicators found in response"
                    exploit.response_data = {
                        "status_code": response.get("status_code", 0),
                        "body": (response.get("body", "") or "")[:500],
                        "url": response.get("url", ""),
                    }
                    logger.info(f"[NOT CONFIRMED] {lead.vuln_type} at {exploit.endpoint}")

            except Exception as e:
                logger.error(f"[EXPLOIT] Error testing exploit: {e}")
                exploit.success = False
                exploit.evidence = f"Error: {e}"

    def _generate_report(self, duration: float) -> dict:
        """Generate analysis report."""
        return {
            'investigation_id': self.context.investigation_id,
            'target_name': self.target_name,
            'started_at': datetime.now().isoformat(),
            'duration_seconds': duration,
            'total_leads': len(self.leads),
            'total_exploits': len(self.exploits),
            'confirmed_vulnerabilities': len(self.confirmed),
            'ai_analyzed': sum(1 for l in self.leads if l.source == 'ai_analysis'),
            'kb_matched': sum(1 for l in self.leads if l.kb_vuln_id),
            'leads': [asdict(l) for l in self.leads],
            'confirmed': [asdict(c) for c in self.confirmed],
        }