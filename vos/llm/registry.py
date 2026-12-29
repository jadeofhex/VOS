"""LLM provider registry."""

import logging
from typing import Optional

from vos.llm.base import LLMProvider

logger = logging.getLogger(__name__)


class ProviderRegistry:
    """Registry of available LLM providers."""

    def __init__(self):
        self._providers: dict[str, type[LLMProvider]] = {}
        self._instances: dict[str, LLMProvider] = {}

    def register(self, name: str, provider_class: type[LLMProvider]):
        """Register a provider class."""
        self._providers[name] = provider_class
        logger.debug(f"Registered LLM provider: {name}")

    def get_provider_class(self, name: str) -> Optional[type[LLMProvider]]:
        """Get a provider class by name."""
        return self._providers.get(name)

    def create_provider(
        self,
        name: str,
        api_key: str,
        model: str,
        **kwargs,
    ) -> Optional[LLMProvider]:
        """Create a provider instance."""
        provider_class = self.get_provider_class(name)

        if not provider_class:
            logger.error(f"Unknown provider: {name}")
            return None

        try:
            provider = provider_class(api_key=api_key, model=model, **kwargs)
            self._instances[name] = provider
            return provider
        except Exception as e:
            logger.error(f"Failed to create provider {name}: {e}")
            return None

    def list_providers(self) -> list[str]:
        """List all registered providers."""
        return list(self._providers.keys())

    def get_instance(self, name: str) -> Optional[LLMProvider]:
        """Get an existing provider instance."""
        return self._instances.get(name)


# Global registry
_registry = ProviderRegistry()


def get_registry() -> ProviderRegistry:
    """Get the global provider registry."""
    return _registry


def register_provider(name: str):
    """Decorator to register a provider."""
    def decorator(cls):
        _registry.register(name, cls)
        return cls
    return decorator