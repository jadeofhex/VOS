"""Prompt compaction helpers — same signal, fewer tokens.

Strips comment-only lines, collapses blank runs, and right-trims padding
before code goes into an LLM prompt. Code semantics used for security
analysis are preserved; only cosmetic bulk is removed.
"""

from __future__ import annotations

from typing import Optional

# Comment markers safe to strip in essentially every language VOS analyzes:
#   //  line comment (js/ts/go/java/php/c/rust/...)
#   /*  and  */  block-comment boundaries
#   <!--  HTML/XML comment open
#   #!  shebang
_SLICE_PREFIXES = ("//", "/*", "*/", "<!--", "#!")


def compact_code(
    text: str,
    max_chars: Optional[int] = None,
    strip_hash_comments: bool = False,
) -> str:
    """Compact source text for prompt inclusion.

    Args:
        text: raw source snippet.
        max_chars: optional hard cap (appends a compaction marker).
        strip_hash_comments: also drop ``#``-comment lines (safe for
            python/ruby/sh/yaml/php; leave False for JS/TS/Go/Rust/Java
            where ``#`` is not a line comment).

    Returns:
        Compacted source; never raises, never returns None.
    """
    if not text:
        return ""
    if strip_hash_comments:
        prefixes: tuple = _SLICE_PREFIXES + ("#",)
    else:
        prefixes = _SLICE_PREFIXES
    kept: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            if kept and kept[-1] == "":
                continue
            kept.append("")
            continue
        if stripped.startswith(prefixes):
            continue
        kept.append(line.rstrip())
    while kept and kept[-1] == "":
        kept.pop()
    out = "\n".join(kept)
    if max_chars and len(out) > max_chars:
        out = out[:max_chars] + "\n... [compacted]"
    return out
