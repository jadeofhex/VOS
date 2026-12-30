"""Autonomous internet research: advisory lookup and public PoC hunting.

DuckDuckGo (HTML endpoint) + NVD API 2.0, with a local disk cache and
graceful degradation — every failure path returns empty results and a
warning log, never an exception. Results feed the engagement:
zero-day crafting learns from public PoC intelligence, and findings
carry ``research`` bundles into reports and advisories.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import hashlib
import html as html_mod
import json
import logging
import re
import time
from pathlib import Path
from typing import Any, Coroutine, Optional
from urllib.parse import parse_qs, unquote, urlparse

import httpx

logger = logging.getLogger(__name__)

DDG_HTML_URL = "https://html.duckduckgo.com/html/"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) VOS security-research"

_POC_HOST_MARKERS = (
    "github.com",
    "gitlab.com",
    "exploit-db.com",
    "packetstormsecurity.com",
    "rapid7.com",
    "snyk.io",
    "hackerone.com",
    "offsec.com",
    "infosec",
)

_RESULT_ANCHOR = re.compile(
    r'<a[^>]*class="[^"]*result__a[^"]*"[^>]*href="([^"]+)"[^>]*>(.*?)</a>',
    re.S | re.I,
)
_RESULT_SNIPPET = re.compile(
    r'<a[^>]*class="[^"]*result__snippet[^"]*"[^>]*>(.*?)</a>',
    re.S | re.I,
)
_TAG = re.compile(r"<[^>]+>")


def _clean(text: str) -> str:
    return html_mod.unescape(_TAG.sub("", text or "")).strip()


def _ddg_redirect_target(href: str) -> str:
    """Resolve DuckDuckGo's /l/?uddg= redirect wrapper to the real URL."""
    if href.startswith("//"):
        href = "https:" + href
    try:
        parsed = urlparse(href)
        if "duckduckgo.com" in parsed.netloc and parsed.path.startswith("/l/"):
            qs = parse_qs(parsed.query)
            if qs.get("uddg"):
                return unquote(qs["uddg"][0])
    except ValueError:
        pass
    return href


class WebResearcher:
    """Async web research with disk cache. Never raises on network failure."""

    def __init__(
        self,
        cache_dir: Optional[Any] = None,
        ttl_days: int = 7,
        timeout: float = 15.0,
    ):
        self.cache_dir = (
            Path(cache_dir).expanduser()
            if cache_dir
            else Path.home() / ".vos" / "cache" / "research"
        )
        self.ttl_seconds = max(1, int(ttl_days)) * 86400
        self.timeout = float(timeout)
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            logger.debug(f"[RESEARCH] cache dir unavailable: {exc}")

    # -- disk cache -----------------------------------------------------------
    def _cache_path(self, namespace: str, query: str) -> Path:
        digest = hashlib.sha256(f"{namespace}|{query}".encode("utf-8", errors="replace")).hexdigest()[:32]
        return self.cache_dir / f"{namespace}_{digest}.json"

    def _cache_get(self, path: Path) -> Optional[Any]:
        try:
            if path.exists() and time.time() - path.stat().st_mtime < self.ttl_seconds:
                return json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.debug(f"[RESEARCH] cache read failed: {exc}")
        return None

    def _cache_put(self, path: Path, payload: Any) -> None:
        try:
            path.write_text(json.dumps(payload, default=str), encoding="utf-8")
        except Exception as exc:
            logger.debug(f"[RESEARCH] cache write failed: {exc}")

    # -- HTTP -----------------------------------------------------------------
    async def _get(self, client: httpx.AsyncClient, url: str, params: Optional[dict] = None) -> str:
        resp = await client.get(url, params=params)
        resp.raise_for_status()
        return resp.text

    async def search(self, query: str, limit: int = 8) -> list[dict]:
        """DuckDuckGo web search -> [{title, url, snippet}]. Empty on failure."""
        query = (query or "").strip()
        if not query:
            return []
        cache_path = self._cache_path("ddg", query)
        cached = self._cache_get(cache_path)
        if isinstance(cached, list):
            return cached[:limit]
        results: list[dict] = []
        try:
            async with httpx.AsyncClient(
                timeout=self.timeout,
                headers={"User-Agent": USER_AGENT},
                follow_redirects=True,
            ) as client:
                text = await self._get(client, DDG_HTML_URL, params={"q": query})
            anchors = _RESULT_ANCHOR.findall(text)
            snippets = [_clean(s) for s in _RESULT_SNIPPET.findall(text)]
            for idx, (href, title_html) in enumerate(anchors[: max(limit, 1)]):
                url = _ddg_redirect_target(html_mod.unescape(href))
                if not url.startswith("http"):
                    continue
                results.append(
                    {
                        "title": _clean(title_html)[:200],
                        "url": url,
                        "snippet": snippets[idx][:300] if idx < len(snippets) else "",
                    }
                )
        except Exception as exc:
            logger.warning(f"[RESEARCH] DDG search failed for {query!r}: {exc}")
            return []
        self._cache_put(cache_path, results)
        return results

    async def nvd_lookup(self, cve_id: str) -> dict:
        """NVD API 2.0 lookup -> {description, references, published}. Empty on failure."""
        cve_id = (cve_id or "").strip().upper()
        if not cve_id.startswith("CVE-"):
            return {}
        cache_path = self._cache_path("nvd", cve_id)
        cached = self._cache_get(cache_path)
        if isinstance(cached, dict) and cached:
            return cached
        out: dict = {}
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                text = await self._get(client, NVD_API_URL, params={"cveId": cve_id})
            data = json.loads(text)
            vulns = data.get("vulnerabilities") or []
            if vulns:
                cve = vulns[0].get("cve", {}) or {}
                desc = next(
                    (
                        d.get("value", "")
                        for d in cve.get("descriptions", [])
                        if d.get("lang") == "en"
                    ),
                    "",
                )
                out = {
                    "description": str(desc)[:1200],
                    "references": [
                        str(r.get("url", ""))
                        for r in (cve.get("references") or [])[:10]
                        if r.get("url")
                    ],
                    "published": str(cve.get("published", "")),
                }
        except Exception as exc:
            logger.warning(f"[RESEARCH] NVD lookup failed for {cve_id}: {exc}")
            out = {}
        if out:
            self._cache_put(cache_path, out)
        return out

    async def poc_hunt(self, query: str, cve_id: str = "", limit: int = 5) -> list[dict]:
        """Hunt public PoC / exploit references for a vulnerability query."""
        query = (query or "").strip()
        cve_id = (cve_id or "").strip()
        if not query and not cve_id:
            return []
        queries: list[str] = []
        if cve_id:
            queries.append(f"{cve_id} exploit poc")
        if query:
            queries.append(f"{query} proof of concept exploit")
            queries.append(f"{query} exploit github")
        try:
            batches = await asyncio.gather(
                *(self.search(q, limit=limit) for q in queries),
                return_exceptions=True,
            )
        except Exception as exc:
            logger.warning(f"[RESEARCH] poc_hunt failed: {exc}")
            return []
        refs: list[dict] = []
        seen: set[str] = set()
        for batch in batches:
            if isinstance(batch, Exception) or not isinstance(batch, list):
                continue
            for hit in batch:
                url = str(hit.get("url", ""))
                if not url or url in seen:
                    continue
                if any(marker in url for marker in _POC_HOST_MARKERS):
                    seen.add(url)
                    refs.append(
                        {
                            "title": str(hit.get("title", ""))[:160],
                            "url": url,
                            "snippet": str(hit.get("snippet", ""))[:240],
                            "source": "web",
                        }
                    )
        if refs:
            self._cache_put(self._cache_path("poc", f"{cve_id}|{query}"), refs)
        return refs[: max(limit * 2, 1)]

    async def summarize_finding(self, finding: dict) -> dict:
        """Combine NVD + PoC hunt for one finding -> compact research bundle."""
        cve_id = ""
        related = finding.get("related_cves") or []
        if related:
            cve_id = str(related[0])
        query = str(
            finding.get("vuln_name") or finding.get("vuln_id") or cve_id or ""
        ).strip()
        nvd = await self.nvd_lookup(cve_id) if cve_id else {}
        poc_refs = await self.poc_hunt(query, cve_id=cve_id) if (query or cve_id) else []
        bundle: dict[str, Any] = {}
        if cve_id:
            bundle["cve_id"] = cve_id
        if nvd:
            bundle["nvd"] = nvd
        if poc_refs:
            bundle["poc_refs"] = poc_refs
        sources = (["nvd"] if nvd else []) + (["web"] if poc_refs else [])
        if sources:
            bundle["sources"] = sources
        return bundle


def run_research(coro: Coroutine) -> Any:
    """Run a researcher coroutine from sync code (console commands, handlers).

    Works both outside and inside a running event loop (dedicated thread).
    """
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()
