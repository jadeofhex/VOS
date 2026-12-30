"""NVIDIA NIM provider implementation."""

import asyncio
import json
import logging
from typing import Optional

import requests

from vos.llm.base import LLMProvider, LLMResponse
from vos.llm.registry import register_provider

logger = logging.getLogger(__name__)


@register_provider("nvidia")
class NVIDIAProvider(LLMProvider):
    """NVIDIA NIM API provider."""

    BASE_URL = "https://integrate.api.nvidia.com/v1"
    # NVIDIA's free tier is brutally slow for reasoning models — the same
    # trivial prompt measured at 29.5s, 115s and >120s across attempts
    # (303 hidden reasoning tokens for a one-word answer). 300s is the
    # floor for reliability; small max_tokens budgets get exhausted by
    # hidden reasoning and return empty content.
    REQUEST_TIMEOUT = 300

    # Reasoning-model families served through NIM: floor the token budget
    # so hidden reasoning cannot starve the visible content (observed live:
    # qwen exhausted a 1024-token budget and returned content=null).
    REASONING_MODEL_PREFIXES = ("qwen/", "openai/gpt-oss", "minimaxai/", "deepseek-ai/DeepSeek-R")
    MIN_REASONING_TOKENS = 2048

    def _effective_max_tokens(self, max_tokens: Optional[int]) -> int:
        """Apply the reasoning-model token floor when required."""
        requested = max_tokens or 1024
        if any(self.model.startswith(p) for p in self.REASONING_MODEL_PREFIXES):
            return max(requested, self.MIN_REASONING_TOKENS)
        return requested
    MAX_RATE_LIMIT_RETRIES = 2
    RATE_LIMIT_BACKOFF = 2.0

    def __init__(self, api_key: str, model: str = "qwen/qwen4-35b-a3b", **kwargs):
        super().__init__(api_key, model, **kwargs)
        self.api_key = api_key
        self.headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }

    async def _post(
        self,
        payload: dict,
        headers: Optional[dict] = None,
        timeout: Optional[int] = None,
        stream: bool = False,
    ):
        """POST in a worker thread (keeps the event loop free) with retry on
        429/503 — NIM throttles under load and a bounded backoff gets through
        instead of failing the call."""
        send_headers = headers or self.headers
        wait = self.RATE_LIMIT_BACKOFF
        response = None
        for attempt in range(self.MAX_RATE_LIMIT_RETRIES + 1):
            # requests is blocking: run it off the event loop so concurrent
            # callers, semaphores and asyncio timeouts behave correctly.
            response = await asyncio.to_thread(
                requests.post,
                f"{self.BASE_URL}/chat/completions",
                headers=send_headers,
                json=payload,
                timeout=timeout or self.REQUEST_TIMEOUT,
                stream=stream,
            )
            if response.status_code in (429, 503) and attempt < self.MAX_RATE_LIMIT_RETRIES:
                retry_after = response.headers.get("Retry-After")
                try:
                    delay = float(retry_after) if retry_after else wait
                except (TypeError, ValueError):
                    delay = wait
                delay = max(0.5, min(delay, 30.0))
                logger.warning(
                    f"NVIDIA NIM rate limited ({response.status_code}); "
                    f"retrying in {delay:.0f}s "
                    f"(attempt {attempt + 1}/{self.MAX_RATE_LIMIT_RETRIES})"
                )
                await asyncio.sleep(delay)
                wait *= 2.5
                continue
            return response
        return response

    @property
    def provider_name(self) -> str:
        return "nvidia"

    async def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        max_tokens: Optional[int] = None,
        temperature: float = 0.5,
        **kwargs,
    ) -> LLMResponse:
        """Generate response using NVIDIA NIM API.

        Self-healing for reasoning models: when hidden reasoning exhausts
        the whole max_tokens budget (content=null, finish_reason=length),
        retry once with ``chat_template_kwargs: {"enable_thinking": false}``
        — documented for Qwen-family models on NIM; models that don't
        support the kwarg ignore it and the retry simply fails like before.
        """
        enable_thinking = kwargs.pop("enable_thinking", None)
        try:
            return await self._generate_once(
                prompt,
                system_prompt,
                max_tokens,
                temperature,
                enable_thinking=enable_thinking,
                **kwargs,
            )
        except RuntimeError as exc:
            if (
                enable_thinking is not False
                and "exhausted max_tokens on hidden reasoning" in str(exc)
            ):
                logger.warning(
                    "[NVIDIA] hidden reasoning exhausted the token budget; "
                    "retrying once with enable_thinking=false"
                )
                return await self._generate_once(
                    prompt,
                    system_prompt,
                    max_tokens,
                    temperature,
                    enable_thinking=False,
                    **kwargs,
                )
            raise

    async def _generate_once(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        max_tokens: Optional[int] = None,
        temperature: float = 0.5,
        enable_thinking: Optional[bool] = None,
        **kwargs,
    ) -> LLMResponse:
        """One NIM API attempt (the former generate body)."""
        messages = []

        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})

        messages.append({"role": "user", "content": prompt})

        payload = {
            "model": self.model,
            "messages": messages,
            "max_tokens": self._effective_max_tokens(max_tokens),
            "temperature": temperature,
            "top_p": 1,
            "stream": False,
        }
        if enable_thinking is False:
            # NIM forwards this to the model chat template (Qwen family).
            payload["chat_template_kwargs"] = {"enable_thinking": False}

        response = None
        try:
            # requests in a worker thread (see _post); the historical
            # "httpx has issues with NVIDIA API" workaround predates the
            # threaded transport — blocking calls froze the event loop and
            # made concurrent timeouts fire spuriously.
            response = await self._post(payload)

            # Check for HTTP errors (never log headers — they carry the key)
            if response.status_code != 200:
                error_msg = f"NVIDIA API error {response.status_code}: {response.text[:200]}"
                logger.error(error_msg)
                raise RuntimeError(error_msg)

            data = response.json()

            # Validate response structure
            choices = data.get("choices") or []
            if not choices:
                error_msg = f"NVIDIA API returned invalid response: {str(data)[:200]}"
                logger.error(error_msg)
                raise RuntimeError(error_msg)

            # Safe extraction with fallbacks; NVIDIA reasoning models return
            # hidden reasoning_content alongside content.
            choice = choices[0]
            message = choice.get("message") or {}
            content = (message.get("content") or "").strip()
            if not content and choice.get("text"):
                content = str(choice.get("text") or "").strip()
            reasoning = message.get("reasoning_content") or ""
            finish_reason = choice.get("finish_reason")

            if not content:
                if finish_reason == "length" and reasoning:
                    raise RuntimeError(
                        "NVIDIA reasoning model exhausted max_tokens on hidden "
                        "reasoning before producing content; increase max_tokens"
                    )
                raise RuntimeError(
                    f"NVIDIA API returned empty content (finish_reason={finish_reason})"
                )

            model = data.get("model", self.model)
            usage = data.get("usage", {})
            tokens = usage.get("total_tokens", 0) if isinstance(usage, dict) else 0

            return LLMResponse(
                content=content,
                model=model,
                provider=self.provider_name,
                tokens_used=tokens,
                finish_reason=finish_reason,
                metadata={**data, "reasoning_content": reasoning},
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
            logger.error(f"NVIDIA NIM API error: {e}{detail}")
            raise

    async def generate_stream(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        max_tokens: Optional[int] = None,
        temperature: float = 0.5,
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
            "top_p": 1,
            "stream": True,
        }

        try:
            # Threaded POST (see _post); note iter_lines() still reads on the
            # event loop — acceptable because the pipeline uses generate(),
            # not streaming.
            response = await self._post(
                payload,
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
            logger.error(f"NVIDIA NIM streaming error: {e}")
            raise

    def count_tokens(self, text: str) -> int:
        """Count tokens (approximate)."""
        return len(text) // 4

    def get_context_length(self) -> int:
        """Get context length for model."""
        # NVIDIA NIM models typically have 128k context
        return 128000