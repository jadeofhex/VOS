"""Grok (xAI) provider implementation."""

import logging
from typing import Optional

import httpx

from vos.llm.base import LLMProvider, LLMResponse
from vos.llm.registry import register_provider

logger = logging.getLogger(__name__)


@register_provider("grok")
class GrokProvider(LLMProvider):
    """Grok (xAI) API provider."""

    BASE_URL = "https://api.x.ai/v1"

    def __init__(self, api_key: str, model: str = "grok-beta", **kwargs):
        super().__init__(api_key, model, **kwargs)
        self.client = httpx.AsyncClient(
            base_url=self.BASE_URL,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            timeout=60.0,
        )

    @property
    def provider_name(self) -> str:
        return "grok"

    async def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        max_tokens: Optional[int] = None,
        temperature: float = 0.7,
        **kwargs,
    ) -> LLMResponse:
        """Generate response using Grok API."""
        messages = []

        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})

        messages.append({"role": "user", "content": prompt})

        payload = {
            "model": self.model,
            "messages": messages,
            "max_tokens": max_tokens or 4096,
            "temperature": temperature,
        }

        try:
            response = await self.client.post("/chat/completions", json=payload)
            response.raise_for_status()

            data = response.json()

            return LLMResponse(
                content=data["choices"][0]["message"]["content"],
                model=data["model"],
                provider=self.provider_name,
                tokens_used=data.get("usage", {}).get("total_tokens", 0),
                finish_reason=data["choices"][0].get("finish_reason"),
                metadata=data,
            )

        except Exception as e:
            logger.error(f"Grok API error: {e}")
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
                        data = line[6:]
                        if data == "[DONE]":
                            break

                        import json
                        chunk = json.loads(data)
                        if "choices" in chunk and len(chunk["choices"]) > 0:
                            delta = chunk["choices"][0].get("delta", {})
                            if "content" in delta:
                                yield delta["content"]

        except Exception as e:
            logger.error(f"Grok streaming error: {e}")
            raise

    def count_tokens(self, text: str) -> int:
        """Count tokens (approximate)."""
        return len(text) // 4

    def get_context_length(self) -> int:
        """Get context length for model."""
        # Grok models typically have large context
        return 128000