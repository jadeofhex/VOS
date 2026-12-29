"""Anthropic Claude provider implementation."""

import logging
from typing import Optional

import httpx

from vos.llm.base import LLMProvider, LLMResponse
from vos.llm.registry import register_provider

logger = logging.getLogger(__name__)


@register_provider("anthropic")
class AnthropicProvider(LLMProvider):
    """Anthropic Claude API provider."""

    BASE_URL = "https://api.anthropic.com/v1"

    def __init__(self, api_key: str, model: str = "claude-3-5-sonnet-20241022", **kwargs):
        super().__init__(api_key, model, **kwargs)
        self.client = httpx.AsyncClient(
            base_url=self.BASE_URL,
            headers={
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "Content-Type": "application/json",
            },
            timeout=60.0,
        )

    @property
    def provider_name(self) -> str:
        return "anthropic"

    async def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        max_tokens: Optional[int] = None,
        temperature: float = 0.7,
        **kwargs,
    ) -> LLMResponse:
        """Generate response using Anthropic API."""
        payload = {
            "model": self.model,
            "max_tokens": max_tokens or 4096,
            "temperature": temperature,
            "messages": [
                {"role": "user", "content": prompt},
            ],
        }

        if system_prompt:
            payload["system"] = system_prompt

        try:
            response = await self.client.post("/messages", json=payload)
            response.raise_for_status()

            data = response.json()

            return LLMResponse(
                content=data["content"][0]["text"],
                model=data["model"],
                provider=self.provider_name,
                tokens_used=data.get("usage", {}).get("input_tokens", 0) + 
                           data.get("usage", {}).get("output_tokens", 0),
                finish_reason=data.get("stop_reason"),
                metadata=data,
            )

        except Exception as e:
            logger.error(f"Anthropic API error: {e}")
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
            "max_tokens": max_tokens or 4096,
            "temperature": temperature,
            "messages": [
                {"role": "user", "content": prompt},
            ],
            "stream": True,
        }

        if system_prompt:
            payload["system"] = system_prompt

        try:
            async with self.client.stream("POST", "/messages", json=payload) as response:
                async for line in response.aiter_lines():
                    if line.startswith("data: "):
                        data = line[6:]

                        import json
                        chunk = json.loads(data)

                        if chunk.get("type") == "content_block_delta":
                            delta = chunk.get("delta", {})
                            if "text" in delta:
                                yield delta["text"]

        except Exception as e:
            logger.error(f"Anthropic streaming error: {e}")
            raise

    def count_tokens(self, text: str) -> int:
        """Count tokens (approximate)."""
        return len(text) // 4

    def get_context_length(self) -> int:
        """Get context length for model."""
        context_lengths = {
            "claude-3-5-sonnet-20241022": 200000,
            "claude-3-opus-20240229": 200000,
            "claude-3-sonnet-20240229": 200000,
            "claude-3-haiku-20240307": 200000,
        }
        return context_lengths.get(self.model, 200000)