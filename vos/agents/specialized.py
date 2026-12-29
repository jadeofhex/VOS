"""Specialized agents for specific security research tasks."""

import logging
from typing import Optional

from vos.agents.base import Agent, AgentType, AgentContext, AgentResult
from vos.llm import LLMRouter, ContextBuilder
from vos.knowledge.manager import VulnerabilityKnowledgeManager

logger = logging.getLogger(__name__)


class ResearchAgent(Agent):
    """Agent for security research and hypothesis generation.
    
    Uses the vulnerability knowledge base to guide research and
    generate specific, actionable hypotheses.
    """

    def __init__(self, agent_id: str, objective: str, context: AgentContext):
        super().__init__(agent_id, AgentType.RESEARCH, objective, context)
        self.llm_router = LLMRouter()
        self.context_builder = ContextBuilder()
        self.knowledge = VulnerabilityKnowledgeManager()

    async def execute(self) -> AgentResult:
        """Execute research task."""
        try:
            # Build context from repository
            from pathlib import Path
            repo_path = Path(self.context.repository_path)

            context = self.context_builder.build_analysis_context(
                repository_path=repo_path,
                include_routes=True,
                include_dependencies=True,
                include_security_patterns=True,
            )

            # Get investigation priorities from knowledge base
            priorities = self.knowledge.get_investigation_priorities()
            priority_list = "\n".join([
                f"- {p['category']}: {p['reason']}" 
                for p in priorities[:5]
            ])

            # Get research plan
            research_plan = self.knowledge.get_research_plan(str(repo_path))
            plan_summary = "\n".join([
                f"Phase {p['phase']}: {p['name']}" 
                for p in research_plan
            ])

            # Generate research prompt with knowledge base context
            prompt = f"""You are a security research agent investigating a repository.

Objective: {self.objective}

Repository Context:
{context}

## Vulnerability Research Priorities:
{priority_list}

## Research Plan:
{plan_summary}

Based on this codebase, generate security research hypotheses. Focus on:
1. Potential vulnerabilities (use the knowledge base categories)
2. Security weaknesses
3. Areas that need investigation
4. Attack surfaces
5. Vulnerability chaining opportunities

For each hypothesis, provide:
- Vulnerability type (from knowledge base)
- Specific location in code
- Exploitation potential
- Chain potential with other vulnerabilities

Provide specific, actionable hypotheses with supporting evidence from the code.
"""

            # Get LLM response
            response = await self.llm_router.generate(
                prompt=prompt,
                system_prompt="You are an expert security researcher. Generate specific, evidence-based hypotheses using the vulnerability knowledge base.",
                max_tokens=4096,
            )

            return AgentResult(
                success=True,
                output=response.content,
                confidence=0.8,
                evidence=[f"Generated via {response.provider}/{response.model}"],
            )

        except Exception as e:
            logger.error(f"Research agent failed: {e}")
            return AgentResult(
                success=False,
                output=None,
                confidence=0.0,
                errors=[str(e)],
            )


class SourceCodeAnalysisAgent(Agent):
    """Agent for deep source code analysis."""

    def __init__(self, agent_id: str, objective: str, context: AgentContext):
        super().__init__(agent_id, AgentType.LANGUAGE, objective, context)
        self.llm_router = LLMRouter()
        self.context_builder = ContextBuilder()

    async def execute(self) -> AgentResult:
        """Execute source code analysis."""
        try:
            from pathlib import Path
            repo_path = Path(self.context.repository_path)

            # Build detailed context
            context = self.context_builder.build_analysis_context(
                repository_path=repo_path,
                include_routes=True,
                include_dependencies=False,
                include_security_patterns=True,
            )

            prompt = f"""You are a source code analysis agent.

Objective: {self.objective}

Codebase Context:
{context}

Analyze the source code for:
1. Security vulnerabilities
2. Code quality issues
3. Potential attack vectors
4. Missing security controls
5. Dangerous patterns

Provide detailed findings with specific file locations and line numbers.
"""

            response = await self.llm_router.generate(
                prompt=prompt,
                system_prompt="You are an expert source code analyst. Provide specific, detailed findings.",
                max_tokens=4096,
            )

            return AgentResult(
                success=True,
                output=response.content,
                confidence=0.85,
                evidence=[f"Analysis via {response.provider}/{response.model}"],
            )

        except Exception as e:
            logger.error(f"Source code analysis agent failed: {e}")
            return AgentResult(
                success=False,
                output=None,
                confidence=0.0,
                errors=[str(e)],
            )


class ExploitDevelopmentAgent(Agent):
    """Agent for exploit development and testing.
    
    Uses the vulnerability knowledge base to develop specific,
    working exploits for identified vulnerabilities.
    """

    def __init__(self, agent_id: str, objective: str, context: AgentContext):
        super().__init__(agent_id, AgentType.RESEARCH, objective, context)
        self.llm_router = LLMRouter()
        self.context_builder = ContextBuilder()
        self.knowledge = VulnerabilityKnowledgeManager()

    async def execute(self) -> AgentResult:
        """Execute exploit development task."""
        try:
            from pathlib import Path
            repo_path = Path(self.context.repository_path)

            context = self.context_builder.build_analysis_context(
                repository_path=repo_path,
                include_routes=True,
                include_dependencies=False,
                include_security_patterns=True,
            )

            # Get exploit strategies from knowledge base
            exploit_strategies = []
            for vuln in self.knowledge.list_all_vulnerabilities()[:10]:
                strategies = self.knowledge.get_exploit_strategies(vuln.id)
                if strategies:
                    exploit_strategies.append({
                        "vuln": vuln.name,
                        "id": vuln.id,
                        "strategies": strategies[:2],
                    })

            strategies_summary = "\n".join([
                f"- {s['vuln']}: {s['strategies'][0]['name'] if s['strategies'] else 'N/A'}"
                for s in exploit_strategies[:5]
            ])

            prompt = f"""You are an exploit development agent.

Objective: {self.objective}

Codebase Context:
{context}

## Available Exploit Strategies from Knowledge Base:
{strategies_summary}

Based on the identified vulnerabilities, develop exploit strategies:
1. Identify exploitable weaknesses (match against knowledge base patterns)
2. Develop proof-of-concept approaches (use knowledge base exploit techniques)
3. Suggest testing methodologies
4. Provide exploitation steps
5. Identify vulnerability chaining opportunities

For each exploit:
- Specify the vulnerability type from the knowledge base
- Provide specific payload examples
- List required tools and prerequisites
- Assess difficulty and impact

Focus on controlled, safe testing in isolated environments.
"""

            response = await self.llm_router.generate(
                prompt=prompt,
                system_prompt="You are an expert exploit developer. Provide safe, controlled testing approaches using the vulnerability knowledge base.",
                max_tokens=4096,
            )

            return AgentResult(
                success=True,
                output=response.content,
                confidence=0.75,
                evidence=[f"Exploit development via {response.provider}/{response.model}"],
            )

        except Exception as e:
            logger.error(f"Exploit development agent failed: {e}")
            return AgentResult(
                success=False,
                output=None,
                confidence=0.0,
                errors=[str(e)],
            )


class ExploitExecutionAgent(Agent):
    """Agent for executing exploits in controlled environments."""

    def __init__(self, agent_id: str, objective: str, context: AgentContext):
        super().__init__(agent_id, AgentType.TESTING, objective, context)
        self.llm_router = LLMRouter()

    async def execute(self) -> AgentResult:
        """Execute exploit testing in controlled environment."""
        try:
            # This agent would execute exploits in a sandboxed environment
            # For now, generate testing strategy

            prompt = f"""You are an exploit execution agent.

Objective: {self.objective}

Repository: {self.context.repository_path}

Develop a controlled testing strategy:
1. Safe execution environment setup
2. Test execution steps
3. Expected outcomes
4. Evidence collection
5. Cleanup procedures

Focus on safe, controlled testing that doesn't cause harm.
"""

            response = await self.llm_router.generate(
                prompt=prompt,
                system_prompt="You are an expert in controlled security testing. Prioritize safety.",
                max_tokens=4096,
            )

            return AgentResult(
                success=True,
                output=response.content,
                confidence=0.7,
                evidence=[f"Testing strategy via {response.provider}/{response.model}"],
            )

        except Exception as e:
            logger.error(f"Exploit execution agent failed: {e}")
            return AgentResult(
                success=False,
                output=None,
                confidence=0.0,
                errors=[str(e)],
            )


class ValidationAgent(Agent):
    """Agent for validating findings and hypotheses."""

    def __init__(self, agent_id: str, objective: str, context: AgentContext):
        super().__init__(agent_id, AgentType.VALIDATION, objective, context)
        self.llm_router = LLMRouter()
        self.context_builder = ContextBuilder()

    async def execute(self) -> AgentResult:
        """Execute validation task."""
        try:
            from pathlib import Path
            repo_path = Path(self.context.repository_path)

            context = self.context_builder.build_analysis_context(
                repository_path=repo_path,
                include_routes=True,
                include_dependencies=False,
                include_security_patterns=True,
            )

            prompt = f"""You are a validation agent.

Objective: {self.objective}

Codebase Context:
{context}

Validate findings by:
1. Confirming vulnerability existence
2. Verifying exploitability
3. Assessing impact
4. Determining severity
5. Providing evidence

Be rigorous and evidence-based.
"""

            response = await self.llm_router.generate(
                prompt=prompt,
                system_prompt="You are an expert validator. Be rigorous and evidence-based.",
                max_tokens=4096,
            )

            return AgentResult(
                success=True,
                output=response.content,
                confidence=0.9,
                evidence=[f"Validation via {response.provider}/{response.model}"],
            )

        except Exception as e:
            logger.error(f"Validation agent failed: {e}")
            return AgentResult(
                success=False,
                output=None,
                confidence=0.0,
                errors=[str(e)],
            )