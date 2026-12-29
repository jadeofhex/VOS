"""Groq provider implementation."""

import asyncio
import json
import logging
from typing import Optional

import requests

from vos.llm.base import LLMProvider, LLMResponse
from vos.llm.registry import register_provider

logger = logging.getLogger(__name__)


@register_provider("groq")
class GroqProvider(LLMProvider):
    """Groq API provider - ultra-fast inference."""

    BASE_URL = "https://api.groq.com/openai/v1"

    # Reasoning models (gpt-oss family) spend tokens on hidden reasoning
    # before producing visible content; a tiny max_tokens budget is fully
    # consumed by reasoning and the API returns empty content with
    # finish_reason="length". Floor the budget for that model family.
    REASONING_MODEL_PREFIXES = ("openai/gpt-oss",)
    MIN_REASONING_TOKENS = 1024

    def __init__(self, api_key: str, model: str = "openai/gpt-oss-120b", **kwargs):
        super().__init__(api_key, model, **kwargs)
        self.api_key = api_key
        self.headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }

    def _effective_max_tokens(self, max_tokens: Optional[int]) -> int:
        """Apply the reasoning-model token floor when required."""
        requested = max_tokens or 4096
        if any(self.model.startswith(p) for p in self.REASONING_MODEL_PREFIXES):
            return max(requested, self.MIN_REASONING_TOKENS)
        return requested

    # Groq rate-limits on tokens-per-minute; a 429 usually clears within the
    # same minute, so retry a bounded number of times with backoff instead of
    # failing the whole call.
    MAX_RATE_LIMIT_RETRIES = 2
    RATE_LIMIT_BACKOFF = 2.0

    async def _post(
        self,
        url: str,
        payload: dict,
        timeout: int = 60,
        headers: Optional[dict] = None,
        stream: bool = False,
    ):
        """POST in a worker thread (keeps the event loop free) with 429 retry."""
        send_headers = headers or self.headers
        delay = self.RATE_LIMIT_BACKOFF
        response = None
        for attempt in range(self.MAX_RATE_LIMIT_RETRIES + 1):
            # requests is blocking: run it off the event loop so concurrent
            # callers, semaphores and asyncio timeouts behave correctly.
            response = await asyncio.to_thread(
                requests.post,
                url,
                headers=send_headers,
                json=payload,
                timeout=timeout,
                stream=stream,
            )
            if response.status_code == 429 and attempt < self.MAX_RATE_LIMIT_RETRIES:
                retry_after = response.headers.get("Retry-After")
                try:
                    wait = float(retry_after) if retry_after else delay
                except (TypeError, ValueError):
                    wait = delay
                wait = max(0.5, min(wait, 30.0))
                logger.warning(
                    f"Groq rate limited (429); retrying in {wait:.0f}s "
                    f"(attempt {attempt + 1}/{self.MAX_RATE_LIMIT_RETRIES})"
                )
                await asyncio.sleep(wait)
                delay *= 2.5
                continue
            return response
        return response

    @property
    def provider_name(self) -> str:
        return "groq"

    async def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        max_tokens: Optional[int] = None,
        temperature: float = 0.7,
        **kwargs,
    ) -> LLMResponse:
        """Generate response using Groq API."""
        messages = []

        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})

        messages.append({"role": "user", "content": prompt})

        payload = {
            "model": self.model,
            "messages": messages,
            "max_tokens": self._effective_max_tokens(max_tokens),
            "temperature": temperature,
        }

        response = None
        try:
            response = await self._post(
                f"{self.BASE_URL}/chat/completions",
                payload,
                timeout=60,
            )
            response.raise_for_status()

            data = response.json()

            choices = data.get("choices") or []
            if not choices:
                error_detail = data.get("error") or str(data)[:200]
                raise RuntimeError(f"Groq API returned no choices: {error_detail}")

            choice = choices[0]
            message = choice.get("message") or {}
            content = (message.get("content") or "").strip()
            reasoning = message.get("reasoning") or ""
            finish_reason = choice.get("finish_reason")

            if not content:
                if finish_reason == "length" and reasoning:
                    raise RuntimeError(
                        "Groq reasoning model exhausted max_tokens on hidden "
                        "reasoning before producing content; increase max_tokens"
                    )
                raise RuntimeError(
                    f"Groq API returned empty content (finish_reason={finish_reason})"
                )

            return LLMResponse(
                content=content,
                model=data.get("model", self.model),
                provider=self.provider_name,
                tokens_used=data.get("usage", {}).get("total_tokens", 0),
                finish_reason=finish_reason,
                metadata={**data, "reasoning": reasoning},
            )

        except Exception as e:
            # Never log request headers (they carry the API key); include a
            # short response-body excerpt when available for diagnosis.
            detail = ""
            if response is not None:
                try:
                    detail = f" body={response.text[:200]}"
                except Exception:
                    pass
            logger.error(f"Groq API error: {e}{detail}")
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
            "max_tokens": self._effective_max_tokens(max_tokens),
            "temperature": temperature,
            "stream": True,
        }

        try:
            response = await self._post(
                f"{self.BASE_URL}/chat/completions",
                payload,
                timeout=60,
                headers={**self.headers, "Accept": "text/event-stream"},
                stream=True,
            )
            response.raise_for_status()

            for line in response.iter_lines():
                if line:
                    line_str = line.decode("utf-8")
                    if line_str.startswith("data: "):
                        data = line_str[6:]
                        if data == "[DONE]":
                            break

                        try:
                            chunk = json.loads(data)
                        except ValueError:
                            continue  # skip malformed SSE lines
                        if "choices" in chunk and len(chunk["choices"]) > 0:
                            delta = chunk["choices"][0].get("delta", {})
                            content = delta.get("content")
                            if content:
                                yield content

        except Exception as e:
            logger.error(f"Groq streaming error: {e}")
            raise

    def count_tokens(self, text: str) -> int:
        """Count tokens (approximate)."""
        return len(text) // 4

    def get_context_length(self) -> int:
        """Get context length for model."""
        # Groq models typically have 128k context
        return 128000