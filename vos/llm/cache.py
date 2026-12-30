"""Persistent LLM response cache — cuts token spend on repeated analysis.

Identical prompts (same provider, model, and generation parameters) are
served from a local SQLite store instead of re-hitting the provider.
Analysis prompts are deterministic per finding, so re-scans, re-runs,
retry loops, and console sessions hit the cache hard.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Optional, Union


class LLMCache:
    """SQLite-backed LLM response cache with TTL and hit statistics."""

    def __init__(
        self,
        db_path: Optional[Union[str, Path]] = None,
        ttl_days: int = 90,
    ):
        if db_path is None:
            db_path = Path.home() / ".vos" / "cache" / "llm_cache.db"
        self.db_path = Path(db_path).expanduser()
        self.ttl_seconds = max(1, int(ttl_days)) * 86400
        self._lock = threading.Lock()
        self._stats: dict[str, int] = {
            "hits": 0,
            "misses": 0,
            "puts": 0,
            "tokens_saved": 0,
            "errors": 0,
        }
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
            self._conn.execute(
                """CREATE TABLE IF NOT EXISTS llm_cache (
                    key TEXT PRIMARY KEY,
                    provider TEXT,
                    model TEXT,
                    response_json TEXT,
                    tokens_used INTEGER DEFAULT 0,
                    created_at REAL,
                    hits INTEGER DEFAULT 0
                )"""
            )
            self._conn.commit()
        except Exception:
            self._conn = None  # type: ignore[assignment]
            self._stats["errors"] += 1

    # -- key ----------------------------------------------------------------
    @staticmethod
    def make_key(
        *,
        prompt: str,
        system_prompt: Optional[str] = None,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        provider: str = "",
        model: str = "",
    ) -> str:
        temp_bucket = "none" if temperature is None else f"{round(float(temperature), 2)}"
        raw = json.dumps(
            {
                "p": prompt,
                "s": system_prompt or "",
                "m": max_tokens,
                "t": temp_bucket,
                "pr": provider,
                "mo": model,
            },
            sort_keys=True,
            default=str,
        )
        return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()

    # -- operations -----------------------------------------------------------
    def get(self, key: str) -> Optional[dict]:
        """Return a cached response dict, or None on miss/expiry/error."""
        if self._conn is None:
            self._stats["misses"] += 1
            return None
        try:
            with self._lock:
                row = self._conn.execute(
                    "SELECT response_json, created_at FROM llm_cache WHERE key = ?",
                    (key,),
                ).fetchone()
                if row is None:
                    self._stats["misses"] += 1
                    return None
                response_json, created_at = row
                if time.time() - float(created_at or 0) > self.ttl_seconds:
                    self._conn.execute("DELETE FROM llm_cache WHERE key = ?", (key,))
                    self._conn.commit()
                    self._stats["misses"] += 1
                    return None
                self._conn.execute(
                    "UPDATE llm_cache SET hits = hits + 1 WHERE key = ?", (key,)
                )
                self._conn.commit()
                self._stats["hits"] += 1
                return json.loads(response_json)
        except Exception:
            self._stats["errors"] += 1
            return None

    def put(self, key: str, response: dict) -> None:
        """Store a response dict (LLMResponse fields, JSON-safe)."""
        if self._conn is None:
            return
        try:
            tokens = int(response.get("tokens_used") or 0)
            with self._lock:
                self._conn.execute(
                    """INSERT OR REPLACE INTO llm_cache
                       (key, provider, model, response_json, tokens_used, created_at, hits)
                       VALUES (?, ?, ?, ?, ?, ?, 0)""",
                    (
                        key,
                        str(response.get("provider", "")),
                        str(response.get("model", "")),
                        json.dumps(response, default=str),
                        tokens,
                        time.time(),
                    ),
                )
                self._conn.commit()
                self._stats["puts"] += 1
        except Exception:
            self._stats["errors"] += 1

    def record_savings(self, tokens: int) -> None:
        """Account tokens that a cache hit avoided spending."""
        self._stats["tokens_saved"] += int(tokens or 0)

    def stats(self) -> dict:
        with self._lock:
            entries = -1
            if self._conn is not None:
                try:
                    entries = int(
                        self._conn.execute("SELECT COUNT(*) FROM llm_cache").fetchone()[0]
                    )
                except Exception:
                    entries = -1
            return {**self._stats, "entries": entries}

    def clear(self) -> int:
        if self._conn is None:
            return 0
        with self._lock:
            try:
                cur = self._conn.execute("DELETE FROM llm_cache")
                self._conn.commit()
                return int(cur.rowcount)
            except Exception:
                self._stats["errors"] += 1
                return 0
