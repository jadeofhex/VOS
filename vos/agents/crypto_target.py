"""Crypto-node / Bitcoin-family codebase detection.

Firo, Bitcoin, Dash and their forks share an attack-surface shape that
generic web patterns miss: RPC argument parsing, wire serialization,
consensus/amount arithmetic, wallet key handling, P2P message decoding,
and payment-channel logic. Detecting that shape gives discovery the
right file priorities and gives reasoning/zero-day crafting domain
guidance (the ``crypto`` ecosystem).
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# Structural markers of a Bitcoin-family C++ node codebase. Two or more
# hits => crypto target (a single header name can appear in unrelated repos).
_MARKERS = (
    "src/arith_uint256.h",
    "src/base58.h",
    "src/serialize.h",
    "src/key.h",
    "src/script/script.h",
    "src/primitives/transaction.h",
    "src/rpc/register.h",
    "src/validationinterface.h",
)

# Family hints, checked in order (forks keep bitcoin-* file names, so the
# fork-specific hints must come first).
_FAMILY_HINTS = {
    "firo": ("firo", "zcoin", "znode"),
    "dash": ("dash",),
    "digibyte": ("digibyte",),
    "monero": ("monero",),
    "bitcoin": ("bitcoin", "bitcoind"),
}

# High-value attack surfaces mapped to the paths that indicate them.
_SURFACES = {
    "rpc": ("src/rpc",),
    "wallet": ("src/wallet",),
    "serialization": ("src/serialize.h", "src/base58.cpp", "src/arith_uint256.cpp"),
    "p2p": ("src/protocol.cpp", "src/net.cpp", "src/blockencodings.cpp"),
    "consensus": (
        "src/validation", "src/primitives", "src/pow", "src/consensus",
        "src/miner.cpp", "src/validationinterface.cpp",
    ),
    "channels": ("src/bip47", "src/masternodes", "src/llmq"),
    "crypto-primitives": ("src/crypto", "src/secp256k1", "src/key.cpp", "src/pubkey"),
}


def _detect_family(root: Path) -> str:
    blobs: list[str] = []
    for hint_file in ("COPYING", "README.md"):
        try:
            blobs.append(
                (root / hint_file).read_text(encoding="utf-8", errors="ignore")[:3000].lower()
            )
        except OSError:
            continue
    try:
        blobs.append(root.name.lower())
    except OSError:
        pass
    blob = "\n".join(blobs)
    for family, hints in _FAMILY_HINTS.items():
        if any(hint in blob for hint in hints):
            return family
    return ""


def detect_crypto_target(repo_path: Path | str) -> dict:
    """Return ``{is_crypto, family, surfaces, evidence}`` for a repo path.

    Never raises — any failure degrades to ``is_crypto=False``.
    """
    try:
        root = Path(repo_path)
        if not root.is_dir():
            return {"is_crypto": False, "family": "", "surfaces": [], "evidence": []}
        evidence = [m for m in _MARKERS if (root / m).exists()]
        is_crypto = len(evidence) >= 2
        if not is_crypto:
            return {"is_crypto": False, "family": "", "surfaces": [], "evidence": evidence}
        surfaces = [
            name
            for name, paths in _SURFACES.items()
            if any((root / p).exists() for p in paths)
        ]
        return {
            "is_crypto": True,
            "family": _detect_family(root),
            "surfaces": surfaces,
            "evidence": evidence,
        }
    except Exception as exc:
        logger.debug(f"[CRYPTO] detection failed: {exc}")
        return {"is_crypto": False, "family": "", "surfaces": [], "evidence": []}


def is_crypto_target(repo_path: Path | str) -> bool:
    """True when the repo looks like a Bitcoin-family crypto node codebase."""
    return bool(detect_crypto_target(repo_path).get("is_crypto"))
