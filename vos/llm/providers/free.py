"""Free LLM provider implementation (local/Ollama/etc)."""

import logging
from typing import Optional

import httpx

from vos.llm.base import LLMProvider, LLMResponse
from vos.llm.registry import register_provider

logger = logging.getLogger(__name__)


@register_provider("free")
class FreeLLMProvider(LLMProvider):
    """Free/local LLM provider (Ollama, LM Studio, etc)."""

    def __init__(
        self,
        api_key: str = "",
        model: str = "llama3.1",
        base_url: str = "http://localhost:11434",
        **kwargs,
    ):
        super().__init__(api_key, model, **kwargs)
        self.base_url = base_url
        self.client = httpx.AsyncClient(
            base_url=base_url,
            timeout=5.0,  # Short timeout for local service check
        )

    @property
    def provider_name(self) -> str:
        return "free"

    async def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        max_tokens: Optional[int] = None,
        temperature: float = 0.7,
        **kwargs,
    ) -> LLMResponse:
        """Generate response using local/free LLM (Ollama)."""
        # Check if Ollama is running
        try:
            health_check = await self.client.get("/api/tags")
            if health_check.status_code != 200:
                raise Exception("Ollama is not running or not accessible")
        except Exception as e:
            error_msg = f"Ollama not available: {str(e)}. Start Ollama with 'ollama serve' or install from https://ollama.ai"
            logger.error(error_msg)
            raise Exception(error_msg)

        # Ollama-style API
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
            response = await self.client.post("/api/generate", json=payload)
            
            if response.status_code != 200:
                error_msg = f"Ollama API error {response.status_code}: {response.text[:200]}"
                logger.error(error_msg)
                raise Exception(error_msg)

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
            logger.error(f"Ollama API error: {e}")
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
            async with self.client.stream("POST", "/api/generate", json=payload) as response:
                async for line in response.aiter_lines():
                    if line:
                        import json
                        chunk = json.loads(line)
                        if "response" in chunk:
                            yield chunk["response"]
                        if chunk.get("done"):
                            break

        except Exception as e:
            logger.error(f"Free LLM streaming error: {e}")
            raise

    def count_tokens(self, text: str) -> int:
        """Count tokens (approximate)."""
        return len(text) // 4

    def get_context_length(self) -> int:
        """Get context length (depends on local model)."""
        return 8192