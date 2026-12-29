"""Local LLM provider implementation (Ollama, LM Studio, etc)."""

import logging
from typing import Optional

import requests

from vos.llm.base import LLMProvider, LLMResponse
from vos.llm.registry import register_provider

logger = logging.getLogger(__name__)


@register_provider("local")
class LocalLLMProvider(LLMProvider):
    """Local LLM provider (Ollama, LM Studio, etc)."""

    def __init__(
        self,
        api_key: str = "",
        model: str = "llama3.1",
        base_url: str = "http://localhost:11434",
        **kwargs,
    ):
        super().__init__(api_key, model, **kwargs)
        self.base_url = base_url.rstrip("/")

    @property
    def provider_name(self) -> str:
        return "local"

    async def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        max_tokens: Optional[int] = None,
        temperature: float = 0.7,
        **kwargs,
    ) -> LLMResponse:
        """Generate response using local LLM (Ollama-style API)."""
        payload = {
            "model": self.model,
            "prompt": prompt,
            "system": system_prompt or "",
            "stream": False,
            "options": {
                "temperature": temperature,
                "num_predict": max_tokens or 4096,
            },
        }

        try:
            response = requests.post(
                f"{self.base_url}/api/generate",
                json=payload,
                timeout=120,
            )
            response.raise_for_status()

            data = response.json()

            return LLMResponse(
                content=data.get("response", ""),
                model=self.model,
                provider=self.provider_name,
                tokens_used=data.get("eval_count", 0),
                finish_reason="stop",
                metadata=data,
            )

        except Exception as e:
            logger.error(f"Local LLM API error: {e}")
            raise

    async def generate_stream(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        max_tokens: Optional[int] = None,
        temperature: float = 0.7,
        **kwargs,
    ):
        """Generate streaming response."""
        payload = {
            "model": self.model,
            "prompt": prompt,
            "system": system_prompt or "",
            "stream": True,
            "options": {
                "temperature": temperature,
                "num_predict": max_tokens or 4096,
            },
        }

        try:
            response = requests.post(
                f"{self.base_url}/api/generate",
                json=payload,
                stream=True,
                timeout=120,
            )
            response.raise_for_status()

            for line in response.iter_lines():
                if line:
                    import json
                    chunk = json.loads(line)
                    if "response" in chunk:
                        yield chunk["response"]
                    if chunk.get("done"):
                        break

        except Exception as e:
            logger.error(f"Local LLM streaming error: {e}")
            raise

    def count_tokens(self, text: str) -> int:
        """Count tokens (approximate)."""
        return len(text) // 4

    def get_context_length(self) -> int:
        """Get context length (depends on local model)."""
        return 8192