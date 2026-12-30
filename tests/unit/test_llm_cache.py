"""LLM response cache + router cache-integration tests."""

import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from vos.llm.base import LLMResponse
from vos.llm.cache import LLMCache
from vos.llm.router import LLMRouter


class TestLLMCache(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cache = LLMCache(db_path=Path(self.tmp.name) / "cache.db", ttl_days=1)

    def tearDown(self):
        self.tmp.cleanup()

    def test_put_get_roundtrip(self):
        key = LLMCache.make_key(prompt="hi", provider="p", model="m")
        self.assertIsNone(self.cache.get(key))
        resp = {
            "content": "hello", "model": "m", "provider": "p",
            "tokens_used": 42, "finish_reason": None, "metadata": None,
        }
        self.cache.put(key, resp)
        hit = self.cache.get(key)
        self.assertIsNotNone(hit)
        self.assertEqual(hit["content"], "hello")
        self.assertEqual(hit["tokens_used"], 42)
        stats = self.cache.stats()
        self.assertEqual(stats["hits"], 1)
        self.assertGreaterEqual(stats["misses"], 1)

    def test_key_deterministic_and_parameter_sensitive(self):
        k1 = LLMCache.make_key(prompt="a", temperature=0.2, provider="p")
        k2 = LLMCache.make_key(prompt="a", temperature=0.2, provider="p")
        k3 = LLMCache.make_key(prompt="a", temperature=0.9, provider="p")
        k4 = LLMCache.make_key(prompt="b", temperature=0.2, provider="p")
        self.assertEqual(k1, k2)
        self.assertNotEqual(k1, k3)
        self.assertNotEqual(k1, k4)

    def test_record_savings_and_clear(self):
        key = LLMCache.make_key(prompt="x")
        self.cache.put(key, {"content": "y", "model": "m", "provider": "p",
                             "tokens_used": 5, "finish_reason": None, "metadata": None})
        self.cache.record_savings(100)
        stats = self.cache.stats()
        self.assertEqual(stats["tokens_saved"], 100)
        self.assertGreaterEqual(stats["entries"], 1)
        self.assertGreaterEqual(self.cache.clear(), 1)


class _FakeProvider:
    provider_name = "fake"
    model = "fake-model"

    def __init__(self):
        self.calls = 0

    async def generate(self, prompt, system_prompt=None, max_tokens=None,
                       temperature=0.7, **kwargs):
        self.calls += 1
        return LLMResponse(
            content=f"response-{self.calls}", model=self.model,
            provider=self.provider_name, tokens_used=11,
        )


def _bare_router(provider, cache):
    """LLMRouter without config/provider loading (cache + stats only)."""
    router = LLMRouter.__new__(LLMRouter)
    router.config = mock.Mock()
    router.config.get = lambda key, default=None: default
    router.registry = mock.Mock()
    router._providers = {provider.provider_name: provider}
    router._cache = cache
    router.token_stats = {
        "calls": 0, "provider_calls": 0, "tokens": 0,
        "cache_hits": 0, "tokens_saved": 0,
    }
    return router


class TestRouterCacheIntegration(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cache = LLMCache(db_path=Path(self.tmp.name) / "r.db", ttl_days=1)

    def tearDown(self):
        self.tmp.cleanup()

    def test_second_identical_call_served_from_cache(self):
        provider = _FakeProvider()
        router = _bare_router(provider, self.cache)
        first = asyncio.run(router.generate("analyze this", provider="fake"))
        second = asyncio.run(router.generate("analyze this", provider="fake"))
        self.assertEqual(provider.calls, 1)  # only one real provider call
        # The second call is served from cache: identical content, no new call.
        self.assertEqual(second.content, first.content)
        self.assertEqual(second.content, "response-1")
        stats = router.cache_stats()
        self.assertEqual(stats["cache_hits"], 1)
        self.assertGreaterEqual(stats["tokens_saved"], 11)

    def test_different_prompts_miss_cache(self):
        provider = _FakeProvider()
        router = _bare_router(provider, self.cache)
        asyncio.run(router.generate("prompt-a", provider="fake"))
        asyncio.run(router.generate("prompt-b", provider="fake"))
        self.assertEqual(provider.calls, 2)

    def test_use_cache_false_bypasses(self):
        provider = _FakeProvider()
        router = _bare_router(provider, self.cache)
        asyncio.run(router.generate("same", provider="fake", use_cache=False))
        asyncio.run(router.generate("same", provider="fake", use_cache=False))
        self.assertEqual(provider.calls, 2)


if __name__ == "__main__":
    unittest.main()
