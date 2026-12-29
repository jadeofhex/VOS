"""FreeLLMAPI provider - OpenAI-compatible free LLM API."""

import logging
import os
from typing import Optional

import httpx

from vos.llm.base import LLMProvider, LLMResponse
from vos.llm.registry import register_provider

logger = logging.getLogger(__name__)


@register_provider("freellmapi")
class FreeLLMAPIProvider(LLMProvider):
    """FreeLLMAPI provider - uses local freellmapi gateway (OpenAI-compatible).
    
    FreeLLMAPI runs locally on port 3001 and provides access to 350+ free models
    through an OpenAI-compatible API.
    
    Setup:
        1. Install freellmapi: https://github.com/tashfeenahmed/freellmapi
        2. Start: docker compose up -d
        3. Get API key from dashboard
        4. Set env: export FREELLMAPI_KEY=your_key
    """

    def __init__(
        self,
        api_key: str = "",
        model: str = "auto",
        base_url: str = "http://localhost:3001/v1",
        **kwargs,
    ):
        # Use env var if no key provided
        if not api_key:
            api_key = os.environ.get("FREELLMAPI_KEY", "")
        
        super().__init__(api_key, model, **kwargs)
        self.base_url = base_url.rstrip("/")
        self.client = httpx.AsyncClient(
            base_url=self.base_url,
            timeout=120.0,  # LLM calls can be slow
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
        )

    @property
    def provider_name(self) -> str:
        return "freellmapi"

    async def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        max_tokens: Optional[int] = None,
        temperature: float = 0.7,
        **kwargs,
    ) -> LLMResponse:
        """Generate response using FreeLLMAPI (OpenAI-compatible)."""
        
        # Build messages
        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        payload = {
            "model": self.model,
            "messages": messages,
            "max_tokens": max_tokens or 4096,
            "temperature": temperature,
            "stream": False,
        }

        try:
            logger.info(f"[FreellmAPI] Generating with model={self.model}, max_tokens={max_tokens}")
            
            response = await self.client.post("/chat/completions", json=payload)

            if response.status_code != 200:
                error_msg = f"FreellmAPI error {response.status_code}: {response.text[:500]}"
                logger.error(error_msg)
                raise Exception(error_msg)

            data = response.json()
            
            content = data.get("choices", [{}])[0].get("message", {}).get("content", "")
            usage = data.get("usage", {})
            
            logger.info(f"[FreellmAPI] Success: {len(content)} chars, {usage.get('total_tokens', 0)} tokens")

            return LLMResponse(
                content=content,
                model=data.get("model", self.model),
                provider=self.provider_name,
                tokens_used=usage.get("total_tokens", 0),
                finish_reason=data.get("choices", [{}])[0].get("finish_reason", "stop"),
                metadata={
                    "prompt_tokens": usage.get("prompt_tokens", 0),
                    "completion_tokens": usage.get("completion_tokens", 0),
                },
            )

        except httpx.TimeoutException:
            error_msg = "FreellmAPI request timed out (120s). Model may be overloaded."
            logger.error(error_msg)
            raise Exception(error_msg)
        except Exception as e:
            logger.error(f"FreellmAPI error: {e}")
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
        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        payload = {
            "model": self.model,
            "messages": messages,
            "max_tokens": max_tokens or 4096,
            "temperature": temperature,
            "stream": True,
        }

        try:
            async with self.client.stream("POST", "/chat/completions", json=payload) as response:
                async for line in response.aiter_lines():
                    if line.startswith("data: "):
                        import json
                        data_str = line[6:]  # Remove "data: " prefix
                        if data_str == "[DONE]":
                            break
                        
                        try:
                            chunk = json.loads(data_str)
                            delta = chunk.get("choices", [{}])[0].get("delta", {})
                            if "content" in delta:
                                yield delta["content"]
                        except json.JSONDecodeError:
                            continue

        except Exception as e:
            logger.error(f"FreellmAPI streaming error: {e}")
            raise

    def count_tokens(self, text: str) -> int:
        """Count tokens (approximate for OpenAI models)."""
        return len(text) // 4

    def get_context_length(self) -> int:
        """Get context length (depends on model, assume 128k for auto)."""
        return 128000

    async def list_models(self) -> list[str]:
        """List available models from FreeLLMAPI."""
        try:
            response = await self.client.get("/models")
            if response.status_code == 200:
                data = response.json()
                return [m["id"] for m in data.get("data", [])]
            return []
        except Exception as e:
            logger.error(f"Failed to list models: {e}")
            return []