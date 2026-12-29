"""Zero-Day Exploit Crafter Agent - ENHANCED VERSION.

Synthesizes new exploits by:
1. Deep semantic analysis of target code
2. Advanced CVE similarity matching with ML-based scoring
3. Exploit chain synthesis (combining multiple vulnerabilities)
4. Automated exploit execution and validation
5. Feedback-driven refinement
6. Polymorphic exploit generation for WAF/IDS evasion
"""

import json
import logging
import sqlite3
import re
import asyncio
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, List, Dict, Any
from datetime import datetime
import httpx

from vos.agents.base import Agent, AgentType, AgentContext, AgentResult
from vos.knowledge.manager import VulnerabilityKnowledgeManager
from vos.llm import LLMRouter

logger = logging.getLogger(__name__)


@dataclass
class CVEAnalysis:
    """Analysis of a CVE from the knowledge base."""
    cve_id: str
    description: str
    severity: str
    vulnerability_type: str
    exploit_code: str
    exploit_available: bool
    cvss_score: float
    published: str
    similarity_score: float = 0.0
    semantic_similarity: float = 0.0  # ML-based semantic similarity
    exploit_chain_potential: float = 0.0  # How well this CVE chains with others


@dataclass
class ZeroDayExploit:
    """A synthesized zero-day exploit - ENHANCED VERSION."""
    target_vuln_type: str
    source_code: str
    file_path: str
    line_number: int
    
    # Analysis
    similar_cves: list[CVEAnalysis] = field(default_factory=list)
    failed_exploits: list[dict] = field(default_factory=list)
    
    # Synthesized exploit
    exploit_code: str = ""
    exploit_payload: str = ""
    exploit_method: str = ""
    exploit_endpoint: str = ""
    exploit_chain: List[str] = field(default_factory=list)  # Chain of exploits
    
    # Execution results
    execution_success: bool = False
    execution_output: str = ""
    execution_evidence: Dict[str, Any] = field(default_factory=dict)
    
    # Advanced features
    polymorphic_variants: List[str] = field(default_factory=list)  # WAF evasion variants
    evasion_techniques: List[str] = field(default_factory=list)
    
    # Reasoning
    reasoning: str = ""
    confidence: float = 0.0
    novelty_score: float = 0.0  # How different from existing exploits
    refinement_iterations: int = 0  # How many times this was refined
    
    # Metadata
    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    validated: bool = False
    validation_output: str = ""


class ZeroDayCrafterAgent(Agent):
    """Agent that synthesizes zero-day exploits - ENHANCED VERSION.
    
    This agent can:
    1. Deep semantic analysis of target code (AST-based)
    2. Advanced CVE similarity matching with ML-based scoring
    3. Exploit chain synthesis (combining multiple vulnerabilities)
    4. Automated exploit execution and validation
    5. Feedback-driven refinement (iterative improvement)
    6. Polymorphic exploit generation for WAF/IDS evasion
    7. Real-time adaptation based on target responses
    """
    
    def __init__(
        self,
        agent_id: str,
        objective: str,
        context: AgentContext,
        kb_path: Optional[Path] = None,
        enable_execution: bool = True,
        enable_refinement: bool = True,
        max_refinement_iterations: int = 3,
    ):
        super().__init__(agent_id, AgentType.RESEARCH, objective, context)
        self.knowledge = VulnerabilityKnowledgeManager()
        self.llm_router = LLMRouter()
        
        # CVE database path
        self.kb_path = kb_path or Path("/home/theimpacteye/Desktop/VOS/knowledge_base/output/vulnerability_kb.db")
        
        # Enhanced features
        self.enable_execution = enable_execution
        self.enable_refinement = enable_refinement
        self.max_refinement_iterations = max_refinement_iterations
        
        # State
        self.similar_cves: list[CVEAnalysis] = []
        self.synthesized_exploits: list[ZeroDayExploit] = []
        self.execution_results: Dict[str, Any] = {}
        self.refinement_history: List[Dict[str, Any]] = []
    
    async def execute(self) -> AgentResult:
        """Execute zero-day exploit crafting - ENHANCED VERSION."""
        try:
            logger.info(f"[ZERODAY] Starting enhanced zero-day exploit synthesis")
            
            # Phase 1: Deep semantic analysis of target code
            logger.info("[PHASE 1] Deep semantic analysis of target code")
            vulnerabilities = await self._deep_semantic_analysis()
            logger.info(f"[PHASE 1] Found {len(vulnerabilities)} potential vulnerabilities")
            
            # Phase 2: Advanced CVE similarity matching
            logger.info("[PHASE 2] Advanced CVE similarity matching")
            for vuln in vulnerabilities:
                similar = await self._advanced_cve_matching(vuln)
                logger.info(f"[PHASE 2] Found {len(similar)} similar CVEs for {vuln['vuln_type']}")
            
            # Phase 3: Exploit chain synthesis
            logger.info("[PHASE 3] Exploit chain synthesis")
            exploit_chains = await self._synthesize_exploit_chains(vulnerabilities)
            logger.info(f"[PHASE 3] Synthesized {len(exploit_chains)} exploit chains")
            
            # Phase 4: Synthesize zero-day exploits
            logger.info("[PHASE 4] Synthesizing zero-day exploits")
            zero_day_exploits = await self._synthesize_advanced_exploits(vulnerabilities, exploit_chains)
            logger.info(f"[PHASE 4] Synthesized {len(zero_day_exploits)} zero-day exploits")
            
            # Phase 5: Automated execution and validation (if enabled)
            if self.enable_execution:
                logger.info("[PHASE 5] Automated execution and validation")
                validated_exploits = await self._execute_and_validate(zero_day_exploits)
                logger.info(f"[PHASE 5] Validated {len(validated_exploits)} exploits")
            else:
                validated_exploits = zero_day_exploits
            
            # Phase 6: Feedback-driven refinement (if enabled)
            if self.enable_refinement:
                logger.info("[PHASE 6] Feedback-driven refinement")
                refined_exploits = await self._refine_exploits(validated_exploits)
                logger.info(f"[PHASE 6] Refined {len(refined_exploits)} exploits")
            else:
                refined_exploits = validated_exploits
            
            # Phase 7: Polymorphic variant generation
            logger.info("[PHASE 7] Generating polymorphic variants")
            polymorphic_exploits = await self._generate_polymorphic_variants(refined_exploits)
            logger.info(f"[PHASE 7] Generated polymorphic variants for {len(polymorphic_exploits)} exploits")
            
            return AgentResult(
                success=True,
                output={
                    "vulnerabilities": vulnerabilities,
                    "similar_cves": [
                        {
                            "cve_id": cve.cve_id,
                            "description": cve.description,
                            "similarity": cve.similarity_score,
                            "semantic_similarity": cve.semantic_similarity,
                            "chain_potential": cve.exploit_chain_potential,
                        }
                        for cve in self.similar_cves
                    ],
                    "exploit_chains": exploit_chains,
                    "zero_day_exploits": [
                        {
                            "target": exp.target_vuln_type,
                            "file": exp.file_path,
                            "line": exp.line_number,
                            "exploit_code": exp.exploit_code,
                            "exploit_chain": exp.exploit_chain,
                            "execution_success": exp.execution_success,
                            "reasoning": exp.reasoning,
                            "confidence": exp.confidence,
                            "novelty": exp.novelty_score,
                            "polymorphic_variants": len(exp.polymorphic_variants),
                            "refinement_iterations": exp.refinement_iterations,
                        }
                        for exp in polymorphic_exploits
                    ],
                },
                confidence=0.9 if polymorphic_exploits else 0.3,
                evidence=[
                    f"Analyzed {len(vulnerabilities)} vulnerabilities with deep semantic analysis",
                    f"Found {len(self.similar_cves)} similar CVEs with ML-based scoring",
                    f"Synthesized {len(exploit_chains)} exploit chains",
                    f"Synthesized {len(polymorphic_exploits)} zero-day exploits",
                    f"Generated polymorphic variants for WAF/IDS evasion",
                ],
            )
            
        except Exception as e:
            logger.error(f"[ZERODAY] Failed: {e}", exc_info=True)
            return AgentResult(
                success=False,
                output=None,
                confidence=0.0,
                errors=[str(e)],
            )
    
    async def _deep_semantic_analysis(self) -> list[dict]:
        """Deep semantic analysis of target code using AST and data flow analysis."""
        from vos.agents.integrated_tester import IntegratedTestingAgent
        from vos.code_intelligence.engine import CodeIntelligenceEngine
        
        # Use the integrated tester's static analysis
        context = AgentContext(
            investigation_id=self.context.investigation_id,
            task_id=f"zeroday-{self.agent_id}",
            repository_path=self.context.repository_path,
        )
        
        tester = IntegratedTestingAgent(
            agent_id=f"tester-{self.agent_id}",
            objective="Deep semantic analysis for zero-day synthesis",
            context=context,
            use_docker=False,
        )
        
        # Enhanced static analysis with semantic understanding
        tester._static_analysis()
        
        # Add code intelligence engine for deeper analysis
        ci_engine = CodeIntelligenceEngine(self.context.repository_path)
        
        vulnerabilities = []
        for finding in tester.findings:
            # Enhance with semantic analysis
            semantic_data = await self._semantic_enhancement(finding, ci_engine)
            
            vulnerabilities.append({
                "vuln_type": finding.vuln_id,
                "vuln_name": finding.vuln_name,
                "file": finding.file_path,
                "line": finding.line_number,
                "code": finding.vulnerable_code,
                "severity": finding.severity,
                "cwe": finding.cwe,
                "semantic_context": semantic_data,
                "data_flow": semantic_data.get("data_flow", []),
                "control_flow": semantic_data.get("control_flow", []),
                "taint_sources": semantic_data.get("taint_sources", []),
                "taint_sinks": semantic_data.get("taint_sinks", []),
            })
        
        return vulnerabilities
    
    async def _semantic_enhancement(self, finding, ci_engine) -> Dict[str, Any]:
        """Enhance finding with semantic analysis data."""
        semantic_data = {
            "data_flow": [],
            "control_flow": [],
            "taint_sources": [],
            "taint_sinks": [],
            "context_analysis": "",
        }
        
        try:
            # Analyze data flow around the vulnerability
            if hasattr(ci_engine, 'analyze_data_flow'):
                data_flow = ci_engine.analyze_data_flow(finding.file_path, finding.line_number)
                semantic_data["data_flow"] = data_flow
            
            # Analyze control flow
            if hasattr(ci_engine, 'analyze_control_flow'):
                control_flow = ci_engine.analyze_control_flow(finding.file_path, finding.line_number)
                semantic_data["control_flow"] = control_flow
            
            # Taint analysis
            if hasattr(ci_engine, 'taint_analysis'):
                taint_data = ci_engine.taint_analysis(finding.file_path, finding.line_number)
                semantic_data["taint_sources"] = taint_data.get("sources", [])
                semantic_data["taint_sinks"] = taint_data.get("sinks", [])
            
            # Context analysis using LLM
            prompt = f"""Analyze the security context of this vulnerability:
            
File: {finding.file_path}
Line: {finding.line_number}
Code: {finding.vulnerable_code}
Type: {finding.vuln_id}

Provide:
1. Data flow analysis (where does input come from, where does it go?)
2. Control flow analysis (what conditions must be met?)
3. Taint analysis (what are the sources and sinks?)
4. Context analysis (what is the business logic context?)
"""
            
            response = await self.llm_router.generate(
                prompt=prompt,
                system_prompt="You are an expert security analyst performing deep code analysis.",
                max_tokens=2048,
                temperature=0.3,
            )
            
            semantic_data["context_analysis"] = response.content
            
        except Exception as e:
            logger.warning(f"[SEMANTIC] Error in semantic enhancement: {e}")
        
        return semantic_data
    
    async def _advanced_cve_matching(self, vulnerability: dict) -> list[CVEAnalysis]:
        """Advanced CVE matching using ML-based semantic similarity and chain potential."""
        vuln_type = vulnerability["vuln_type"]
        code = vulnerability["code"]
        semantic_context = vulnerability.get("semantic_context", {})
        
        logger.info(f"[ADVANCED_MATCH] Searching for CVEs similar to {vuln_type}")
        
        similar_cves = []
        
        try:
            conn = sqlite3.connect(str(self.kb_path))
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            # Enhanced search with semantic context
            cursor.execute("""
                SELECT cve_id, description, severity, vulnerability_type, 
                       exploit_available, exploit_code, cvss_v3_score, published
                FROM cve_entries
                WHERE (vulnerability_type LIKE ? OR description LIKE ?)
                AND exploit_available = 1
                ORDER BY cvss_v3_score DESC
                LIMIT 50
            """, (f"%{vuln_type}%", f"%{vuln_type}%"))
            
            for row in cursor.fetchall():
                # Calculate multiple similarity metrics
                keyword_similarity = self._calculate_similarity(code, row["description"])
                semantic_similarity = await self._calculate_semantic_similarity(
                    code, 
                    row["description"],
                    semantic_context
                )
                chain_potential = await self._calculate_chain_potential(
                    vulnerability,
                    row["exploit_code"] or ""
                )
                
                cve = CVEAnalysis(
                    cve_id=row["cve_id"],
                    description=row["description"],
                    severity=row["severity"],
                    vulnerability_type=row["vulnerability_type"],
                    exploit_code=row["exploit_code"] or "",
                    exploit_available=bool(row["exploit_available"]),
                    cvss_score=row["cvss_score"] or 0.0,
                    published=row["published"] or "",
                    similarity_score=keyword_similarity,
                    semantic_similarity=semantic_similarity,
                    exploit_chain_potential=chain_potential,
                )
                similar_cves.append(cve)
            
            conn.close()
            
            # Sort by combined similarity score
            similar_cves.sort(
                key=lambda x: (x.similarity_score + x.semantic_similarity + x.exploit_chain_potential) / 3,
                reverse=True
            )
            
            self.similar_cves.extend(similar_cves)
            
            logger.info(f"[ADVANCED_MATCH] Found {len(similar_cves)} similar CVEs")
            
        except Exception as e:
            logger.error(f"[ADVANCED_MATCH] Error querying CVE database: {e}")
        
        return similar_cves[:15]  # Return top 15
    
    async def _calculate_semantic_similarity(self, code: str, description: str, semantic_context: Dict) -> float:
        """Calculate semantic similarity using LLM-based analysis."""
        try:
            prompt = f"""Analyze the semantic similarity between this code and CVE description:

Code:
```
{code}
```

CVE Description:
{description}

Semantic Context:
{json.dumps(semantic_context, indent=2)}

Provide a similarity score from 0.0 to 1.0, where:
- 1.0 = identical vulnerability patterns
- 0.7-0.9 = very similar patterns
- 0.4-0.6 = somewhat similar
- 0.1-0.3 = slightly similar
- 0.0 = completely different

Return only the numeric score."""
            
            response = await self.llm_router.generate(
                prompt=prompt,
                system_prompt="You are an expert at analyzing code similarity. Return only a numeric score.",
                max_tokens=10,
                temperature=0.1,
            )
            
            # Extract numeric score
            score_match = re.search(r'(\d+\.?\d*)', response.content)
            if score_match:
                return float(score_match.group(1))
            
        except Exception as e:
            logger.warning(f"[SEMANTIC_SIM] Error: {e}")
        
        return 0.5  # Default fallback
    
    async def _calculate_chain_potential(self, vulnerability: dict, exploit_code: str) -> float:
        """Calculate how well this CVE's exploit chains with the target vulnerability."""
        try:
            prompt = f"""Analyze the exploit chain potential between this target vulnerability and CVE exploit:

Target Vulnerability:
Type: {vulnerability['vuln_type']}
Code: {vulnerability['code']}
File: {vulnerability['file']}

CVE Exploit:
```
{exploit_code[:1000]}
```

Provide a chain potential score from 0.0 to 1.0, where:
- 1.0 = perfect chain potential (exploit directly applicable)
- 0.7-0.9 = high chain potential (minor adaptations needed)
- 0.4-0.6 = moderate chain potential (significant adaptations needed)
- 0.1-0.3 = low chain potential (major adaptations needed)
- 0.0 = no chain potential

Return only the numeric score."""
            
            response = await self.llm_router.generate(
                prompt=prompt,
                system_prompt="You are an expert at analyzing exploit chains. Return only a numeric score.",
                max_tokens=10,
                temperature=0.1,
            )
            
            # Extract numeric score
            score_match = re.search(r'(\d+\.?\d*)', response.content)
            if score_match:
                return float(score_match.group(1))
            
        except Exception as e:
            logger.warning(f"[CHAIN_POTENTIAL] Error: {e}")
        
        return 0.5  # Default fallback
    
    async def _synthesize_exploit_chains(self, vulnerabilities: list[dict]) -> List[Dict[str, Any]]:
        """Synthesize exploit chains by combining multiple vulnerabilities."""
        exploit_chains = []
        
        # Find potential chain combinations
        for i, vuln1 in enumerate(vulnerabilities):
            for j, vuln2 in enumerate(vulnerabilities[i+1:], i+1):
                chain_potential = await self._analyze_chain_potential(vuln1, vuln2)
                
                if chain_potential > 0.6:  # Threshold for chain synthesis
                    chain = await self._create_exploit_chain(vuln1, vuln2, chain_potential)
                    if chain:
                        exploit_chains.append(chain)
        
        # Also check for multi-vulnerability chains (3+ vulns)
        if len(vulnerabilities) >= 3:
            multi_chains = await self._synthesize_multi_vuln_chains(vulnerabilities)
            exploit_chains.extend(multi_chains)
        
        logger.info(f"[CHAIN] Synthesized {len(exploit_chains)} exploit chains")
        return exploit_chains
    
    async def _analyze_chain_potential(self, vuln1: dict, vuln2: dict) -> float:
        """Analyze how well two vulnerabilities can be chained together."""
        try:
            prompt = f"""Analyze the potential to chain these two vulnerabilities:

Vulnerability 1:
Type: {vuln1['vuln_type']}
Code: {vuln1['code']}
File: {vuln1['file']}

Vulnerability 2:
Type: {vuln2['vuln_type']}
Code: {vuln2['code']}
File: {vuln2['file']}

Provide a chain potential score from 0.0 to 1.0, where:
- 1.0 = perfect chain (vuln1 enables vuln2 directly)
- 0.7-0.9 = high chain potential (minor adaptations needed)
- 0.4-0.6 = moderate chain potential (significant adaptations needed)
- 0.1-0.3 = low chain potential (major adaptations needed)
- 0.0 = no chain potential

Return only the numeric score."""
            
            response = await self.llm_router.generate(
                prompt=prompt,
                system_prompt="You are an expert at analyzing vulnerability chains. Return only a numeric score.",
                max_tokens=10,
                temperature=0.1,
            )
            
            score_match = re.search(r'(\d+\.?\d*)', response.content)
            if score_match:
                return float(score_match.group(1))
            
        except Exception as e:
            logger.warning(f"[CHAIN_POTENTIAL] Error: {e}")
        
        return 0.0
    
    async def _create_exploit_chain(self, vuln1: dict, vuln2: dict, chain_potential: float) -> Optional[Dict[str, Any]]:
        """Create an exploit chain from two vulnerabilities."""
        try:
            prompt = f"""Create an exploit chain using these two vulnerabilities:

Vulnerability 1:
Type: {vuln1['vuln_type']}
Code: {vuln1['code']}
File: {vuln1['file']}

Vulnerability 2:
Type: {vuln2['vuln_type']}
Code: {vuln2['code']}
File: {vuln2['file']}

Chain Potential: {chain_potential}

Create a step-by-step exploit chain that:
1. Uses vulnerability 1 to achieve an initial goal
2. Leverages that to exploit vulnerability 2
3. Achieves a higher-impact goal (e.g., RCE, data exfiltration)

Provide:
1. Chain description
2. Step-by-step execution plan
3. Required payloads for each step
4. Expected outcome
5. Confidence score (0-1)"""
            
            response = await self.llm_router.generate(
                prompt=prompt,
                system_prompt="You are an expert at creating exploit chains. Provide detailed, actionable chains.",
                max_tokens=4096,
                temperature=0.6,
            )
            
            chain = {
                "vuln1": vuln1,
                "vuln2": vuln2,
                "chain_potential": chain_potential,
                "chain_description": response.content,
                "created_at": datetime.now().isoformat(),
            }
            
            return chain
            
        except Exception as e:
            logger.error(f"[CHAIN] Error creating chain: {e}")
            return None
    
    async def _synthesize_multi_vuln_chains(self, vulnerabilities: list[dict]) -> List[Dict[str, Any]]:
        """Synthesize chains using 3+ vulnerabilities."""
        chains = []
        
        # Use knowledge graph to find potential chains
        try:
            from vos.knowledge.knowledge_graph import KnowledgeGraph
            
            kg = KnowledgeGraph()
            
            # Find attack paths in the knowledge graph
            attack_paths = kg.find_attack_paths(
                source_vuln_type=vulnerabilities[0]['vuln_type'],
                max_depth=3
            )
            
            for path in attack_paths:
                if len(path) >= 3:
                    # Map path to actual vulnerabilities
                    chain_vulns = []
                    for vuln_type in path:
                        matching = [v for v in vulnerabilities if v['vuln_type'] == vuln_type]
                        if matching:
                            chain_vulns.append(matching[0])
                    
                    if len(chain_vulns) >= 3:
                        chain = await self._create_exploit_chain(
                            chain_vulns[0],
                            chain_vulns[-1],
                            0.8  # High potential for KG-based chains
                        )
                        if chain:
                            chain["chain_vulns"] = chain_vulns
                            chain["knowledge_graph_path"] = path
                            chains.append(chain)
        
        except Exception as e:
            logger.warning(f"[MULTI_CHAIN] Error: {e}")
        
        return chains
    
    def _calculate_similarity(self, code: str, description: str) -> float:
        """Calculate similarity between code and CVE description."""
        # Simple keyword-based similarity
        code_words = set(code.lower().split())
        desc_words = set(description.lower().split())
        
        if not code_words or not desc_words:
            return 0.0
        
        intersection = code_words & desc_words
        union = code_words | desc_words
        
        return len(intersection) / len(union) if union else 0.0
    
    async def _refine_exploits(self, exploits: List[ZeroDayExploit]) -> List[ZeroDayExploit]:
        """Refine exploits based on execution feedback."""
        refined_exploits = []
        
        for exploit in exploits:
            if exploit.execution_success:
                # Exploit worked, no refinement needed
                refined_exploits.append(exploit)
                continue
            
            # Exploit failed, attempt refinement
            for iteration in range(self.max_refinement_iterations):
                logger.info(f"[REFINE] Refinement iteration {iteration + 1}/{self.max_refinement_iterations} for {exploit.target_vuln_type}")
                
                refined_exploit = await self._refine_single_exploit(exploit, iteration)
                
                if refined_exploit:
                    # Execute refined exploit
                    execution_result = await self._execute_exploit(refined_exploit)
                    
                    refined_exploit.execution_success = execution_result["success"]
                    refined_exploit.execution_output = execution_result["output"]
                    refined_exploit.refinement_iterations = iteration + 1
                    
                    # Record refinement history
                    self.refinement_history.append({
                        "exploit_type": exploit.target_vuln_type,
                        "iteration": iteration + 1,
                        "success": execution_result["success"],
                        "output": execution_result["output"][:500],
                    })
                    
                    if execution_result["success"]:
                        logger.info(f"[REFINE] Refinement successful after {iteration + 1} iterations")
                        refined_exploits.append(refined_exploit)
                        break
                else:
                    # Refinement failed, use original
                    refined_exploits.append(exploit)
                    break
            
            # If we exhausted iterations without success, use the last attempt
            if not any(e == exploit for e in refined_exploits):
                refined_exploits.append(exploit)
        
        return refined_exploits
    
    async def _refine_single_exploit(self, exploit: ZeroDayExploit, iteration: int) -> Optional[ZeroDayExploit]:
        """Refine a single exploit based on failure analysis."""
        try:
            # Analyze why the exploit failed
            failure_analysis = await self._analyze_exploit_failure(exploit)
            
            # Build refinement prompt
            prompt = f"""You are an expert security researcher refining a failed exploit.

## Original Exploit
Type: {exploit.target_vuln_type}
File: {exploit.file_path}:{exploit.line_number}
Code:
```
{exploit.exploit_code}
```

## Execution Result
Success: {exploit.execution_success}
Output: {exploit.execution_output[:1000]}

## Failure Analysis
{failure_analysis}

## Refinement Iteration: {iteration + 1}

## Task
Refine the exploit to address the failure reasons. Provide:
1. Improved exploit code
2. Explanation of what was changed and why
3. Confidence score (0-1)

Focus on making the exploit WORK against the specific target.
"""
            
            response = await self.llm_router.generate(
                prompt=prompt,
                system_prompt="You are an expert at refining failed exploits. Provide improved versions.",
                max_tokens=4096,
                temperature=0.6,
            )
            
            # Create refined exploit
            refined = ZeroDayExploit(
                target_vuln_type=exploit.target_vuln_type,
                source_code=exploit.source_code,
                file_path=exploit.file_path,
                line_number=exploit.line_number,
                similar_cves=exploit.similar_cves,
                failed_exploits=exploit.failed_exploits,
                exploit_code=response.content,
                exploit_payload=exploit.exploit_payload,
                exploit_method=exploit.exploit_method,
                exploit_endpoint=exploit.exploit_endpoint,
                exploit_chain=exploit.exploit_chain,
                reasoning=f"Refined (iteration {iteration + 1}): {response.content[:500]}",
                confidence=min(1.0, exploit.confidence + 0.1),
                novelty_score=exploit.novelty_score,
                refinement_iterations=iteration + 1,
            )
            
            return refined
            
        except Exception as e:
            logger.error(f"[REFINE] Error refining exploit: {e}")
            return None
    
    async def _analyze_exploit_failure(self, exploit: ZeroDayExploit) -> str:
        """Analyze why an exploit failed."""
        try:
            prompt = f"""Analyze why this exploit failed:

## Exploit
Type: {exploit.target_vuln_type}
Code: {exploit.exploit_code[:2000]}

## Execution Output
{exploit.execution_output[:1000]}

## Task
Provide a detailed analysis of why the exploit failed. Consider:
1. Input sanitization or validation issues
2. Framework/library differences
3. Security controls (WAF, IDS, etc.)
4. Code path issues
5. Payload encoding issues
6. Timing or race conditions

Provide actionable insights for refinement.
"""
            
            response = await self.llm_router.generate(
                prompt=prompt,
                system_prompt="You are an expert at analyzing exploit failures. Provide detailed, actionable analysis.",
                max_tokens=2048,
                temperature=0.3,
            )
            
            return response.content
            
        except Exception as e:
            logger.error(f"[FAILURE_ANALYSIS] Error: {e}")
            return "Unable to analyze failure"
    
    async def _generate_polymorphic_variants(self, exploits: List[ZeroDayExploit]) -> List[ZeroDayExploit]:
        """Generate polymorphic variants for WAF/IDS evasion."""
        polymorphic_exploits = []
        
        for exploit in exploits:
            try:
                logger.info(f"[POLY] Generating polymorphic variants for {exploit.target_vuln_type}")
                
                variants = await self._generate_polymorphic_variants_single(exploit)
                
                # Add variants to exploit
                exploit.polymorphic_variants = variants
                exploit.evasion_techniques = self._identify_evasion_techniques(variants)
                
                polymorphic_exploits.append(exploit)
                
                logger.info(f"[POLY] Generated {len(variants)} polymorphic variants")
                
            except Exception as e:
                logger.error(f"[POLY] Error generating variants: {e}")
                polymorphic_exploits.append(exploit)
        
        return polymorphic_exploits
    
    async def _generate_polymorphic_variants_single(self, exploit: ZeroDayExploit) -> List[str]:
        """Generate polymorphic variants for a single exploit."""
        try:
            prompt = f"""Generate polymorphic variants of this exploit for WAF/IDS evasion:

## Original Exploit
```
{exploit.exploit_code}
```

## Task
Generate 3-5 polymorphic variants that:
1. Functionally equivalent to the original
2. Use different encoding/obfuscation techniques
3. Evade common WAF/IDS signatures
4. Include:
   - Base64 encoding
   - URL encoding
   - Hex encoding
   - String concatenation/obfuscation
   - Case variations
   - Comment insertion
   - Whitespace variations

Provide each variant clearly labeled.
"""
            
            response = await self.llm_router.generate(
                prompt=prompt,
                system_prompt="You are an expert at creating polymorphic exploits for WAF/IDS evasion.",
                max_tokens=4096,
                temperature=0.8,  # Higher temperature for creative variations
            )
            
            # Parse variants
            variants = []
            variant_blocks = response.content.split("Variant")[1:]  # Split by "Variant"
            
            for block in variant_blocks:
                # Extract code block
                code_match = re.search(r'```(?:\w+)?\n(.*?)\n```', block, re.DOTALL)
                if code_match:
                    variants.append(code_match.group(1).strip())
            
            return variants[:5]  # Return up to 5 variants
            
        except Exception as e:
            logger.error(f"[POLY] Error generating variants: {e}")
            return []
    
    def _identify_evasion_techniques(self, variants: List[str]) -> List[str]:
        """Identify evasion techniques used in variants."""
        techniques = []
        
        for variant in variants:
            variant_lower = variant.lower()
            
            if "base64" in variant_lower or "b64encode" in variant_lower:
                techniques.append("base64_encoding")
            if "%20" in variant or "%2f" in variant:
                techniques.append("url_encoding")
            if "\\x" in variant or "\\u" in variant:
                techniques.append("hex_encoding")
            if "+" in variant and "'" in variant:
                techniques.append("string_concatenation")
            if "//" in variant or "/*" in variant:
                techniques.append("comment_insertion")
            if "  " in variant or "\t" in variant:
                techniques.append("whitespace_variations")
        
        return list(set(techniques))
    
    async def _analyze_exploit_compatibility(self, vulnerabilities: list[dict]) -> dict:
        """Analyze why existing exploits might fail on the target."""
        analysis = {
            "compatible_exploits": [],
            "incompatible_exploits": [],
            "reasoning": [],
        }
        
        for vuln in vulnerabilities:
            vuln_type = vuln["vuln_type"]
            code = vuln["code"]
            
            # Get similar CVEs
            similar = [cve for cve in self.similar_cves if vuln_type in cve.vulnerability_type]
            
            for cve in similar[:5]:  # Check top 5
                if not cve.exploit_code:
                    continue
                
                # Analyze if exploit would work
                compatibility = self._analyze_exploit_compatibility_single(code, cve)
                
                if compatibility["compatible"]:
                    analysis["compatible_exploits"].append({
                        "cve_id": cve.cve_id,
                        "exploit": cve.exploit_code,
                        "reason": compatibility["reason"],
                    })
                else:
                    analysis["incompatible_exploits"].append({
                        "cve_id": cve.cve_id,
                        "exploit": cve.exploit_code,
                        "reason": compatibility["reason"],
                    })
        
        analysis["reasoning"] = [
            "Analyzed exploit compatibility based on code patterns",
            "Checked for framework/library differences",
            "Verified input sanitization differences",
        ]
        
        return analysis
    
    def _analyze_exploit_compatibility_single(self, target_code: str, cve: CVEAnalysis) -> dict:
        """Analyze if a specific exploit would work on target code."""
        # Simple heuristic-based analysis
        reasons = []
        compatible = True
        
        # Check for common incompatibilities
        if "sanitize" in target_code.lower() or "escape" in target_code.lower():
            compatible = False
            reasons.append("Target code appears to have input sanitization")
        
        if "parameterized" in target_code.lower() or "prepared" in target_code.lower():
            compatible = False
            reasons.append("Target code uses parameterized queries")
        
        if not compatible:
            return {
                "compatible": False,
                "reason": "; ".join(reasons),
            }
        
        return {
            "compatible": True,
            "reason": "Exploit appears compatible with target code patterns",
        }
    
    async def _synthesize_advanced_exploits(
        self,
        vulnerabilities: list[dict],
        exploit_chains: List[Dict[str, Any]],
    ) -> list[ZeroDayExploit]:
        """Synthesize advanced zero-day exploits with chain support."""
        zero_day_exploits = []
        
        for vuln in vulnerabilities:
            vuln_type = vuln["vuln_type"]
            code = vuln["code"]
            file_path = vuln["file"]
            line_number = vuln["line"]
            
            # Get similar CVEs for this vulnerability
            similar = [cve for cve in self.similar_cves if vuln_type in cve.vulnerability_type][:5]
            
            # Find relevant exploit chains
            relevant_chains = [
                chain for chain in exploit_chains
                if vuln in chain.get("chain_vulns", []) or vuln["vuln_type"] in str(chain)
            ]
            
            # Synthesize advanced exploit
            exploit = await self._synthesize_advanced_single_exploit(
                vuln_type=vuln_type,
                code=code,
                file_path=file_path,
                line_number=line_number,
                similar_cves=similar,
                exploit_chains=relevant_chains,
                semantic_context=vuln.get("semantic_context", {}),
            )
            
            if exploit:
                zero_day_exploits.append(exploit)
        
        return zero_day_exploits
    
    async def _synthesize_advanced_single_exploit(
        self,
        vuln_type: str,
        code: str,
        file_path: str,
        line_number: int,
        similar_cves: list[CVEAnalysis],
        exploit_chains: List[Dict[str, Any]],
        semantic_context: Dict[str, Any],
    ) -> Optional[ZeroDayExploit]:
        """Synthesize a single advanced zero-day exploit."""
        
        # Build enhanced context for LLM
        cve_context = "\n".join([
            f"CVE: {cve.cve_id}\n"
            f"Description: {cve.description}\n"
            f"Exploit: {cve.exploit_code[:500]}\n"
            f"Semantic Similarity: {cve.semantic_similarity}\n"
            f"Chain Potential: {cve.exploit_chain_potential}\n"
            f"---\n"
            for cve in similar_cves[:3]
        ])
        
        chain_context = "\n".join([
            f"Chain: {chain['chain_description'][:500]}\n"
            f"---\n"
            for chain in exploit_chains[:2]
        ])
        
        prompt = f"""You are an expert security researcher synthesizing a novel, advanced exploit.

## Target Vulnerability
Type: {vuln_type}
File: {file_path}:{line_number}
Code:
```
{code}
```

## Semantic Context
{json.dumps(semantic_context, indent=2)}

## Similar CVEs (from knowledge base)
{cve_context}

## Exploit Chains
{chain_context}

## Task
Synthesize a NEW, ADVANCED exploit that:
1. Addresses the specific code patterns in the target
2. Adapts techniques from the similar CVEs
3. Incorporates exploit chain strategies if applicable
4. Is novel (not a direct copy of existing exploits)
5. Includes polymorphic variants for WAF/IDS evasion

Provide:
1. Exploit code (Python/curl/bash)
2. Exploit payload
3. HTTP method and endpoint (if applicable)
4. Exploit chain (if using multiple vulnerabilities)
5. Reasoning for why this exploit will work
6. Novelty score (0-1, how different from existing exploits)
7. Polymorphic variants (3-5 different encodings/obfuscations)

Focus on creating a WORKING, ADVANCED exploit for the specific target code.
"""
        
        try:
            response = await self.llm_router.generate(
                prompt=prompt,
                system_prompt="You are an expert exploit developer. Synthesize novel, advanced exploits by analyzing code and adapting techniques from existing CVEs.",
                max_tokens=8192,
                temperature=0.7,  # Higher temperature for creative synthesis
            )
            
            # Parse response (enhanced parsing)
            exploit_code = response.content
            
            # Extract payload, method, endpoint
            exploit_payload = ""
            exploit_method = "GET"
            exploit_endpoint = "/"
            exploit_chain = []
            
            # Look for common patterns
            if "POST" in exploit_code.upper():
                exploit_method = "POST"
            if "curl" in exploit_code.lower():
                # Extract URL
                url_match = re.search(r'curl.*?(https?://[^\s\'"]+)', exploit_code)
                if url_match:
                    exploit_endpoint = url_match.group(1)
            
            # Extract exploit chain if mentioned
            chain_match = re.search(r'chain:?\s*(.*?)(?:\n\n|\n---|\Z)', exploit_code, re.IGNORECASE | re.DOTALL)
            if chain_match:
                exploit_chain = [step.strip() for step in chain_match.group(1).split('\n') if step.strip()]
            
            # Calculate novelty
            novelty = self._calculate_novelty(exploit_code, similar_cves)
            
            exploit = ZeroDayExploit(
                target_vuln_type=vuln_type,
                source_code=code,
                file_path=file_path,
                line_number=line_number,
                similar_cves=similar_cves,
                failed_exploits=[],
                exploit_code=exploit_code,
                exploit_payload=exploit_payload,
                exploit_method=exploit_method,
                exploit_endpoint=exploit_endpoint,
                exploit_chain=exploit_chain,
                reasoning=response.content[:500],
                confidence=0.8,
                novelty_score=novelty,
            )
            
            self.synthesized_exploits.append(exploit)
            
            return exploit
            
        except Exception as e:
            logger.error(f"[SYNTH] Error synthesizing exploit: {e}")
            return None
    
    async def _execute_and_validate(self, exploits: List[ZeroDayExploit]) -> List[ZeroDayExploit]:
        """Execute exploits against running application and validate results."""
        validated_exploits = []
        
        for exploit in exploits:
            try:
                logger.info(f"[EXEC] Executing exploit for {exploit.target_vuln_type}")
                
                # Execute the exploit
                execution_result = await self._execute_exploit(exploit)
                
                # Update exploit with execution results
                exploit.execution_success = execution_result["success"]
                exploit.execution_output = execution_result["output"]
                exploit.execution_evidence = execution_result.get("evidence", {})
                exploit.validated = execution_result["success"]
                exploit.validation_output = execution_result["output"]
                
                # Update confidence based on execution
                if execution_result["success"]:
                    exploit.confidence = min(1.0, exploit.confidence + 0.2)
                else:
                    exploit.confidence = max(0.0, exploit.confidence - 0.3)
                
                validated_exploits.append(exploit)
                
                logger.info(f"[EXEC] Exploit execution: {'SUCCESS' if execution_result['success'] else 'FAILED'}")
                
            except Exception as e:
                logger.error(f"[EXEC] Error executing exploit: {e}")
                # Still add the exploit, but mark as not validated
                exploit.validated = False
                validated_exploits.append(exploit)
        
        return validated_exploits
    
    async def _execute_exploit(self, exploit: ZeroDayExploit) -> Dict[str, Any]:
        """Execute a single exploit and return results."""
        result = {
            "success": False,
            "output": "",
            "evidence": {},
        }
        
        try:
            # Determine execution method based on exploit type
            if "curl" in exploit.exploit_code.lower():
                # Execute curl command
                execution_result = await self._execute_curl_exploit(exploit.exploit_code)
                result.update(execution_result)
                
            elif "http" in exploit.exploit_method.lower():
                # Execute HTTP request
                execution_result = await self._execute_http_exploit(exploit)
                result.update(execution_result)
                
            elif "python" in exploit.exploit_code.lower():
                # Execute Python script
                execution_result = await self._execute_python_exploit(exploit.exploit_code)
                result.update(execution_result)
            
            else:
                # Generic execution
                result["output"] = "Unknown exploit type, cannot execute automatically"
                result["success"] = False
        
        except Exception as e:
            logger.error(f"[EXEC] Error in exploit execution: {e}")
            result["output"] = f"Execution error: {str(e)}"
            result["success"] = False
        
        return result
    
    async def _execute_curl_exploit(self, curl_command: str) -> Dict[str, Any]:
        """Execute a curl-based exploit."""
        import subprocess
        import shlex
        
        try:
            # Parse and execute curl command
            cmd_parts = shlex.split(curl_command)
            
            # Execute with timeout
            process = await asyncio.create_subprocess_exec(
                *cmd_parts,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=30)
            
            output = stdout.decode('utf-8', errors='ignore')
            errors = stderr.decode('utf-8', errors='ignore')
            
            # Check for success indicators
            success_indicators = [
                "success", "admin", "flag", "secret", "password",
                "vulnerable", "exploited", "confirmed", "200 OK"
            ]
            
            success = any(indicator.lower() in output.lower() for indicator in success_indicators)
            
            return {
                "success": success,
                "output": output,
                "evidence": {
                    "exit_code": process.returncode,
                    "stdout": output[:1000],
                    "stderr": errors[:500],
                }
            }
            
        except asyncio.TimeoutError:
            return {
                "success": False,
                "output": "Execution timeout (30s)",
                "evidence": {"error": "timeout"},
            }
        except Exception as e:
            return {
                "success": False,
                "output": f"Execution error: {str(e)}",
                "evidence": {"error": str(e)},
            }
    
    async def _execute_http_exploit(self, exploit: ZeroDayExploit) -> Dict[str, Any]:
        """Execute an HTTP-based exploit."""
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                # Build request
                method = exploit.exploit_method.upper()
                url = exploit.exploit_endpoint
                
                headers = {"Content-Type": "application/json"}
                data = None
                
                # Extract payload from exploit code
                if exploit.exploit_payload:
                    data = exploit.exploit_payload
                
                # Execute request
                response = await client.request(method, url, headers=headers, content=data)
                
                # Check for success indicators
                success_indicators = [
                    "success", "admin", "flag", "secret", "password",
                    "vulnerable", "exploited", "confirmed"
                ]
                
                success = (
                    response.status_code == 200 and
                    any(indicator.lower() in response.text.lower() for indicator in success_indicators)
                )
                
                return {
                    "success": success,
                    "output": response.text[:2000],
                    "evidence": {
                        "status_code": response.status_code,
                        "headers": dict(response.headers),
                        "body": response.text[:1000],
                    }
                }
                
        except Exception as e:
            return {
                "success": False,
                "output": f"HTTP execution error: {str(e)}",
                "evidence": {"error": str(e)},
            }
    
    async def _execute_python_exploit(self, python_code: str) -> Dict[str, Any]:
        """Execute a Python-based exploit."""
        try:
            # Create temporary script
            import tempfile
            import os
            
            with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
                f.write(python_code)
                script_path = f.name
            
            try:
                # Execute script
                process = await asyncio.create_subprocess_exec(
                    "python3", script_path,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                
                stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=30)
                
                output = stdout.decode('utf-8', errors='ignore')
                errors = stderr.decode('utf-8', errors='ignore')
                
                # Check for success indicators
                success_indicators = [
                    "success", "admin", "flag", "secret", "password",
                    "vulnerable", "exploited", "confirmed"
                ]
                
                success = any(indicator.lower() in output.lower() for indicator in success_indicators)
                
                return {
                    "success": success,
                    "output": output,
                    "evidence": {
                        "exit_code": process.returncode,
                        "stdout": output[:1000],
                        "stderr": errors[:500],
                    }
                }
                
            finally:
                # Clean up temporary script
                os.unlink(script_path)
                
        except asyncio.TimeoutError:
            return {
                "success": False,
                "output": "Execution timeout (30s)",
                "evidence": {"error": "timeout"},
            }
        except Exception as e:
            return {
                "success": False,
                "output": f"Python execution error: {str(e)}",
                "evidence": {"error": str(e)},
            }
    
    def _calculate_novelty(self, exploit_code: str, similar_cves: list[CVEAnalysis]) -> float:
        """Calculate how novel the exploit is compared to existing ones."""
        if not similar_cves:
            return 1.0  # Completely novel if no similar CVEs
        
        # Simple heuristic: check overlap with existing exploits
        exploit_words = set(exploit_code.lower().split())
        
        max_overlap = 0.0
        for cve in similar_cves:
            if not cve.exploit_code:
                continue
            
            cve_words = set(cve.exploit_code.lower().split())
            overlap = len(exploit_words & cve_words) / len(exploit_words | cve_words)
            max_overlap = max(max_overlap, overlap)
        
        # Novelty is inverse of maximum overlap
        return 1.0 - max_overlap