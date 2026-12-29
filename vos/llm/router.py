"""LLM router for provider selection and fallback."""

import logging
from typing import Optional

from vos.config import get_config
from vos.llm.base import LLMProvider, LLMResponse
from vos.llm.registry import get_registry

logger = logging.getLogger(__name__)


class LLMRouter:
    """Routes LLM requests to appropriate providers."""

    def __init__(self):
        self.config = get_config()
        self.registry = get_registry()
        self._providers: dict[str, LLMProvider] = {}

    def _load_providers(self):
        """Load configured providers from config."""
        providers_config = self.config.get("llm.providers", {})

        logger.debug(f"Loading providers from config: {list(providers_config.keys())}")

        for provider_name, provider_config in providers_config.items():
            if not provider_config.get("enabled", False):
                logger.debug(f"Provider {provider_name} is not enabled, skipping")
                continue

            api_key_env = provider_config.get("api_key_env", "")
            
            # Some providers don't need API keys (free, local)
            no_key_providers = ["free", "local"]
            
            if api_key_env:
                api_key = self._get_api_key(api_key_env)
                if not api_key:
                    logger.warning(f"No API key for provider {provider_name} (env var: {api_key_env}), skipping")
                    continue
            elif provider_name in no_key_providers:
                # These providers don't need API keys
                api_key = ""
            else:
                logger.warning(f"No API key configured for provider {provider_name}, skipping")
                continue

            model = provider_config.get("model", "")
            if not model:
                logger.warning(f"No model configured for provider {provider_name}, skipping")
                continue

            logger.debug(f"Creating provider {provider_name} with model {model}")

            provider = self.registry.create_provider(
                name=provider_name,
                api_key=api_key,
                model=model,
            )

            if provider:
                self._providers[provider_name] = provider
                logger.info(f"✓ Loaded provider: {provider_name} ({model})")
            else:
                logger.error(f"✗ Failed to create provider: {provider_name}")

    def _get_api_key(self, env_var: str) -> Optional[str]:
        """Get API key from environment variable or config file."""
        import os
        # First try environment variable
        key = os.environ.get(env_var)
        if key:
            return key
        # Then try stored key in config
        provider_name = env_var.replace("_API_KEY", "").lower()
        stored = self.config.get(f"llm.providers.{provider_name}.api_key", "")
        if stored:
            return stored
        return None

    async def generate(
        self,
        prompt: str,
        provider: Optional[str] = None,
        system_prompt: Optional[str] = None,
        max_tokens: Optional[int] = None,
        temperature: float = 0.7,
        **kwargs,
    ) -> LLMResponse:
        """Generate response using specified or default provider."""
        if not self._providers:
            self._load_providers()

        if not self._providers:
            raise RuntimeError("No LLM providers configured")

        # Use specified provider (strict) or default with fallback across all providers
        if provider:
            if provider not in self._providers:
                raise ValueError(f"Provider not available: {provider}")
            candidates = [self._providers[provider]]
        else:
            default_provider = self.config.get("llm.default_provider")
            fallback_provider = self.config.get("llm.fallback_provider")
            ordered_names: list[str] = []
            for name in [default_provider, fallback_provider, *self._providers.keys()]:
                if name and name in self._providers and name not in ordered_names:
                    ordered_names.append(name)
            candidates = [self._providers[name] for name in ordered_names]

        last_error: Optional[Exception] = None
        for selected_provider in candidates:
            try:
                response = await selected_provider.generate(
                    prompt=prompt,
                    system_prompt=system_prompt,
                    max_tokens=max_tokens,
                    temperature=temperature,
                    **kwargs,
                )
                if not (response.content or "").strip():
                    # Providers can succeed with an empty completion (e.g. bad key/model);
                    # treat that as a failure and try the next provider.
                    raise RuntimeError(
                        f"Provider {selected_provider.provider_name} returned empty content"
                    )
                return response
            except Exception as e:
                last_error = e
                logger.error(f"Provider {selected_provider.provider_name} failed: {e}")

        raise last_error or RuntimeError("No LLM providers configured")

    async def generate_stream(
        self,
        prompt: str,
        provider: Optional[str] = None,
        system_prompt: Optional[str] = None,
        max_tokens: Optional[int] = None,
        temperature: float = 0.7,
        **kwargs,
    ):
        """Generate streaming response."""
        if not self._providers:
            self._load_providers()

        if not self._providers:
            raise RuntimeError("No LLM providers configured")

        # Use specified provider or default
        if provider:
            if provider not in self._providers:
                raise ValueError(f"Provider not available: {provider}")
            selected_provider = self._providers[provider]
        else:
            default_provider = self.config.get("llm.default_provider")
            if default_provider and default_provider in self._providers:
                selected_provider = self._providers[default_provider]
            else:
                selected_provider = next(iter(self._providers.values()))

        async for chunk in selected_provider.generate_stream(
            prompt=prompt,
            system_prompt=system_prompt,
            max_tokens=max_tokens,
            temperature=temperature,
            **kwargs,
        ):
            yield chunk

    def list_providers(self) -> list[str]:
        """List available providers."""
        if not self._providers:
            self._load_providers()
        return list(self._providers.keys())

    def get_provider(self, name: str):
        """Get a specific provider instance."""
        if not self._providers:
            self._load_providers()
        return self._providers.get(name)

    def get_provider(self, name: str) -> Optional[LLMProvider]:
        """Get a specific provider instance."""
        if not self._providers:
            self._load_providers()
        return self._providers.get(name)