"""LLM provider abstraction and integration."""

from vos.llm.base import LLMProvider, LLMResponse
from vos.llm.registry import ProviderRegistry, get_registry
from vos.llm.router import LLMRouter
from vos.llm.context_builder import ContextBuilder
from vos.llm.token_manager import TokenManager

# Import providers to trigger registration
from vos.llm.providers import (
    OpenAIProvider,
    AnthropicProvider,
    OpenRouterProvider,
    NVIDIAProvider,
    GrokProvider,
    GroqProvider,
    FreeLLMProvider,
    LocalLLMProvider,
)

__all__ = [
    "LLMProvider",
    "LLMResponse",
    "ProviderRegistry",
    "get_registry",
    "LLMRouter",
    "ContextBuilder",
    "TokenManager",
    "OpenAIProvider",
    "AnthropicProvider",
    "OpenRouterProvider",
    "NVIDIAProvider",
    "GrokProvider",
    "GroqProvider",
    "FreeLLMProvider",
    "LocalLLMProvider",
]