"""Web researcher: parsing, caching, PoC filtering, graceful failure."""

import json
import tempfile
import unittest
from unittest import mock

import vos.research.web_researcher as wr


DDG_FIXTURE = """
<html><body>
<div class="result">
<a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fgithub.com%2Fexample%2Fpoc-exploit&amp;rut=abc">Example PoC exploit &amp; stuff</a>
<a class="result__snippet" href="#">A working exploit for the target.</a>
</div>
<div class="result">
<a class="result__a" href="https://example.com/page">Plain result</a>
<a class="result__snippet" href="#">Snippet two</a>
</div>
</body></html>
"""

NVD_FIXTURE = {
    "vulnerabilities": [{
        "cve": {
            "descriptions": [{"lang": "en", "value": "desc here"}],
            "references": [{"url": "https://x.example/ref"}],
            "published": "2024-01-01T00:00:00",
        }
    }]
}


class _FakeResponse:
    def __init__(self, text):
        self.text = text

    def raise_for_status(self):
        pass


def _fake_client(text):
    class FakeClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url, params=None):
            return _FakeResponse(text)

    return FakeClient


class TestWebResearcher(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.researcher = wr.WebResearcher(cache_dir=self.tmp.name, ttl_days=1, timeout=2)

    def tearDown(self):
        self.tmp.cleanup()

    def test_ddg_redirect_resolution(self):
        url = wr._ddg_redirect_target(
            "//duckduckgo.com/l/?uddg=https%3A%2F%2Fgithub.com%2Fx%2Fy&utm=z"
        )
        self.assertEqual(url, "https://github.com/x/y")
        self.assertEqual(
            wr._ddg_redirect_target("https://direct.example/x"),
            "https://direct.example/x",
        )

    def test_search_parses_results_and_caches(self):
        with mock.patch.object(wr.httpx, "AsyncClient", _fake_client(DDG_FIXTURE)):
            results = wr.run_research(self.researcher.search("test query"))
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0]["url"], "https://github.com/example/poc-exploit")
        self.assertIn("PoC", results[0]["title"])
        # Second call must be served from disk cache (no client patch -> would
        # attempt real network; cache hit keeps the test hermetic).
        results2 = wr.run_research(self.researcher.search("test query"))
        self.assertEqual(results2, results)

    def test_search_network_failure_is_graceful(self):
        class BoomClient:
            def __init__(self, **kwargs):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def get(self, url, params=None):
                raise wr.httpx.ConnectError("no network")

        with mock.patch.object(wr.httpx, "AsyncClient", BoomClient):
            results = wr.run_research(self.researcher.search("anything"))
        self.assertEqual(results, [])

    def test_nvd_lookup(self):
        with mock.patch.object(
            wr.httpx, "AsyncClient", _fake_client(json.dumps(NVD_FIXTURE))
        ):
            out = wr.run_research(self.researcher.nvd_lookup("cve-2024-1234"))
        self.assertEqual(out["description"], "desc here")
        self.assertEqual(out["references"], ["https://x.example/ref"])
        # Non-CVE input short-circuits
        self.assertEqual(wr.run_research(self.researcher.nvd_lookup("not-a-cve")), {})

    def test_poc_hunt_filters_to_poc_hosts(self):
        async def fake_search(query, limit=8):
            return [
                {"title": "poc repo", "url": "https://github.com/x/y", "snippet": ""},
                {"title": "spam", "url": "https://spam.example.com/", "snippet": ""},
            ]

        with mock.patch.object(self.researcher, "search", side_effect=fake_search):
            refs = wr.run_research(self.researcher.poc_hunt("some vuln"))
        urls = [r["url"] for r in refs]
        self.assertIn("https://github.com/x/y", urls)
        self.assertNotIn("https://spam.example.com/", urls)

    def test_summarize_finding_bundle(self):
        async def fake_nvd(cve_id):
            return {"description": "d", "references": [], "published": ""}

        async def fake_poc(query, cve_id="", limit=5):
            return [{"title": "t", "url": "https://github.com/a/b",
                     "snippet": "", "source": "web"}]

        with mock.patch.object(self.researcher, "nvd_lookup", side_effect=fake_nvd), \
             mock.patch.object(self.researcher, "poc_hunt", side_effect=fake_poc):
            bundle = wr.run_research(self.researcher.summarize_finding(
                {"vuln_name": "sql injection", "related_cves": ["CVE-2024-1"]}
            ))
        self.assertEqual(bundle["cve_id"], "CVE-2024-1")
        self.assertIn("nvd", bundle["sources"])
        self.assertEqual(len(bundle["poc_refs"]), 1)

    def test_summarize_finding_empty_is_clean(self):
        bundle = wr.run_research(self.researcher.summarize_finding({}))
        self.assertEqual(bundle, {})


if __name__ == "__main__":
    unittest.main()
