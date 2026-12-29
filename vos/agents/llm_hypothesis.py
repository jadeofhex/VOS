"""LLM-powered hypothesis generation for security research."""

import json
import logging
from typing import Optional

from vos.llm import LLMRouter

logger = logging.getLogger(__name__)


class HypothesisGenerator:
    """Uses LLM to generate security hypotheses from source code analysis."""

    def __init__(self, provider: Optional[str] = None):
        self.router = LLMRouter()
        self.provider = provider

    async def generate_hypotheses(
        self,
        source_code: str,
        file_path: str,
        findings: list[dict],
        context: str = "",
    ) -> list[dict]:
        """Generate security hypotheses using LLM analysis of source code."""

        prompt = f"""You are an expert security researcher analyzing source code for vulnerabilities.

File: {file_path}

Source Code:
```
{source_code[:8000]}
```

{f"Additional Context:{context}" if context else ""}

{f"Previous findings to consider:{json.dumps(findings[:5], indent=2)}" if findings else ""}

Based on this code, identify potential security vulnerabilities. For each vulnerability:

1. Type (e.g., SQL Injection, XSS, Command Injection, Path Traversal, etc.)
2. Location (function name and approximate line)
3. Severity (critical/high/medium/low)
4. Description of the issue
5. How it could be exploited
6. Suggested test to confirm it

Focus on:
- User input validation
- Authentication/authorization bypasses
- Injection vulnerabilities
- Insecure deserialization
- SSRF possibilities
- Business logic flaws

Return your analysis as JSON array:
[
  {{
    "type": "vulnerability_type",
    "location": "function_name:line",
    "severity": "critical|high|medium|low",
    "description": "detailed description",
    "exploit_scenario": "how to exploit",
    "test_suggestion": "how to test/confirm"
  }}
]

If no vulnerabilities found, return empty array [].
"""

        try:
            response = await self.router.generate(
                prompt=prompt,
                provider=self.provider,
                system_prompt="You are an expert application security researcher. Analyze code for vulnerabilities and provide actionable findings.",
                max_tokens=4096,
                temperature=0.3,
            )

            # Parse the response
            content = response.content.strip()

            # Try to extract JSON from the response
            if "```json" in content:
                content = content.split("```json")[1].split("```")[0]
            elif "```" in content:
                content = content.split("```")[1].split("```")[0]

            hypotheses = json.loads(content)

            if isinstance(hypotheses, list):
                return hypotheses
            return []

        except json.JSONDecodeError as e:
            logger.warning(f"Failed to parse LLM response as JSON: {e}")
            # Try to extract any JSON-like structure
            return self._extract_hypotheses_fallback(response.content)
        except Exception as e:
            logger.error(f"LLM hypothesis generation failed: {e}")
            return []

    def _extract_hypotheses_fallback(self, content: str) -> list[dict]:
        """Fallback extraction when JSON parsing fails."""
        hypotheses = []

        # Look for patterns like "Type: SQL Injection" or "Vulnerability: ..."
        lines = content.split("\n")
        current = {}

        for line in lines:
            line = line.strip()
            if line.startswith("Type:") or line.startswith("Vulnerability:"):
                if current:
                    hypotheses.append(current)
                current = {"type": line.split(":", 1)[1].strip()}
            elif line.startswith("Location:") or line.startswith("File:"):
                current["location"] = line.split(":", 1)[1].strip()
            elif line.startswith("Severity:"):
                current["severity"] = line.split(":", 1)[1].strip().lower()
            elif line.startswith("Description:"):
                current["description"] = line.split(":", 1)[1].strip()

        if current:
            hypotheses.append(current)

        return hypotheses

    async def analyze_exploit_result(
        self,
        exploit_code: str,
        output: str,
        lead_description: str,
    ) -> dict:
        """Use LLM to analyze exploit execution results."""

        prompt = f"""Analyze this exploit attempt:

Lead/Vulnerability: {lead_description}

Exploit Code:
```
{exploit_code[:4000]}
```

Execution Output:
```
{output[:4000]}
```

Determine:
1. Did the exploit succeed? (yes/no/inconclusive)
2. What evidence supports your conclusion?
3. What is the confidence level? (0.0 to 1.0)
4. If inconclusive, what additional testing is needed?

Return as JSON:
{{
  "success": true|false|null,
  "confidence": 0.0-1.0,
  "evidence": ["evidence1", "evidence2"],
  "next_steps": "what to do next if inconclusive"
}}
"""

        try:
            response = await self.router.generate(
                prompt=prompt,
                provider=self.provider,
                max_tokens=2048,
                temperature=0.2,
            )

            content = response.content.strip()
            if "```json" in content:
                content = content.split("```json")[1].split("```")[0]
            elif "```" in content:
                content = content.split("```")[1].split("```")[0]

            return json.loads(content)

        except Exception as e:
            logger.error(f"LLM exploit analysis failed: {e}")
            return {
                "success": None,
                "confidence": 0.0,
                "evidence": [f"Analysis failed: {e}"],
                "next_steps": "Manual review required",
            }

    async def suggest_exploit(
        self,
        vulnerability_type: str,
        source_context: str,
        target_info: str = "",
    ) -> str:
        """Use LLM to suggest an exploit approach."""

        prompt = f"""You are an expert penetration tester. Suggest an exploit approach for:

Vulnerability Type: {vulnerability_type}

Source Code Context:
```
{source_context[:4000]}
```

{f"Target Information:{target_info}" if target_info else ""}

Provide:
1. A proof-of-concept exploit script (Python)
2. The payload to use
3. Expected output if successful
4. How to verify the exploit worked

Format the exploit as a complete, runnable Python script.
"""

        try:
            response = await self.router.generate(
                prompt=prompt,
                provider=self.provider,
                max_tokens=4096,
                temperature=0.4,
            )

            # Extract Python code from response
            content = response.content
            if "```python" in content:
                code = content.split("```python")[1].split("```")[0]
            elif "```" in content:
                code = content.split("```")[1].split("```")[0]
            else:
                code = content

            return code.strip()

        except Exception as e:
            logger.error(f"LLM exploit suggestion failed: {e}")
            return f"# Exploit generation failed: {e}"