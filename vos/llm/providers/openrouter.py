"""OpenRouter provider implementation."""

import logging
from typing import Optional

import httpx

from vos.llm.base import LLMProvider, LLMResponse
from vos.llm.registry import register_provider

logger = logging.getLogger(__name__)


@register_provider("openrouter")
class OpenRouterProvider(LLMProvider):
    """OpenRouter API provider - access to multiple models."""

    BASE_URL = "https://openrouter.ai/api/v1"

    def __init__(self, api_key: str, model: str = "openai/gpt-4o-mini", **kwargs):
        super().__init__(api_key, model, **kwargs)
        self.client = httpx.AsyncClient(
            base_url=self.BASE_URL,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
                "HTTP-Referer": "https://github.com/void-of-source",
                "X-OpenRouter-Title": "VOS Security Research",
            },
            timeout=60.0,
        )

    @property
    def provider_name(self) -> str:
        return "openrouter"

    async def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        max_tokens: Optional[int] = None,
        temperature: float = 0.7,
        **kwargs,
    ) -> LLMResponse:
        """Generate response using OpenRouter API."""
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
            
            if response.status_code != 200:
                error_msg = f"OpenRouter API error {response.status_code}: {response.text[:200]}"
                logger.error(error_msg)
                raise Exception(error_msg)

            data = response.json()

            # Safe extraction with fallbacks
            content = ""
            if "choices" in data and len(data["choices"]) > 0:
                choice = data["choices"][0]
                if "message" in choice:
                    content = choice["message"].get("content", "")
                elif "text" in choice:
                    content = choice.get("text", "")

            if not content:
                logger.warning("OpenRouter API returned empty content")

            model = data.get("model", self.model)
            usage = data.get("usage", {})
            tokens = usage.get("total_tokens", 0) if isinstance(usage, dict) else 0

            return LLMResponse(
                content=content,
                model=model,
                provider=self.provider_name,
                tokens_used=tokens,
                finish_reason=choice.get("finish_reason") if "choices" in data and len(data["choices"]) > 0 else None,
                metadata=data,
            )

        except Exception as e:
            logger.error(f"OpenRouter API error: {e}")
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
            logger.error(f"OpenRouter streaming error: {e}")
            raise

    def count_tokens(self, text: str) -> int:
        """Count tokens (approximate)."""
        return len(text) // 4

    def get_context_length(self) -> int:
        """Get context length (depends on model)."""
        # OpenRouter uses various models, default to reasonable value
        return 128000