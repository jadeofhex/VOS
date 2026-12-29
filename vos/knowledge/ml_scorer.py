"""Instant local ML scoring for findings — the fast path of the knowledge base.

Loads the trained models from ~/.vos/models/ (see model_trainer) and scores
finding text (vulnerable code, analyst notes, function context) in
milliseconds: no LLM round-trip, no network, no GPU.

Every entry point degrades gracefully: if models are missing, corrupt, or
scikit-learn is unavailable, scoring returns None/empty and callers simply
skip the ML enrichment — the pipeline never depends on this module to work.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)

_cache: dict[str, Any] = {"loaded": False, "models": {}, "failed": False}
_MAX_TEXT = 4000


def _models_dir() -> Path:
    from vos.knowledge.model_trainer import MODELS_DIR
    return Path(MODELS_DIR)


def _load() -> dict:
    """Lazily load all available models; never raises."""
    if _cache["loaded"] or _cache["failed"]:
        return _cache["models"]
    _cache["loaded"] = True
    try:
        import joblib
        from vos.knowledge.model_trainer import MODEL_FILES
    except Exception as exc:
        _cache["failed"] = True
        logger.debug(f"[ML-SCORER] unavailable: {exc}")
        return _cache["models"]

    for key, filename in MODEL_FILES.items():
        path = _models_dir() / filename
        if not path.exists():
            continue
        try:
            _cache["models"][key] = joblib.load(path)
        except Exception as exc:
            logger.warning(f"[ML-SCORER] failed to load {key} model: {exc}")
    if _cache["models"]:
        logger.info(
            f"[ML-SCORER] loaded models: {sorted(_cache['models'].keys())}"
        )
    return _cache["models"]


def models_available() -> bool:
    return bool(_load())


def _predict(key: str, text: str) -> Optional[dict]:
    models = _load()
    artifact = models.get(key)
    if artifact is None:
        return None
    try:
        import numpy as np

        vectorizer = artifact["vectorizer"]
        model = artifact["model"]
        labels = artifact.get("labels") or []
        X = vectorizer.transform([text[:_MAX_TEXT]])
        proba = model.predict_proba(X)[0]
        order = np.argsort(proba)[::-1][:3]
        top = [
            {"label": labels[i], "confidence": round(float(proba[i]), 4)}
            for i in order
            if i < len(labels)
        ]
        best = top[0] if top else None
        return {
            "label": best["label"] if best else None,
            "confidence": best["confidence"] if best else 0.0,
            "top3": top,
        }
    except Exception as exc:
        logger.debug(f"[ML-SCORER] prediction failed for {key}: {exc}")
        return None


def score_text(text: str) -> dict[str, Any]:
    """Score free text: vulnerability type + severity + exploitability."""
    result: dict[str, Any] = {}
    text = (text or "").strip()
    if not text:
        return result
    type_pred = _predict("type", text)
    if type_pred:
        result["type"] = type_pred
    severity_pred = _predict("severity", text)
    if severity_pred:
        result["severity"] = severity_pred
    exploit_pred = _predict("exploitability", text)
    if exploit_pred:
        result["exploitability"] = exploit_pred
        result["exploitability"]["positive"] = exploit_pred.get("label") == "1"
    return result


def finding_text(finding: dict) -> str:
    """Build the scoring text for a finding (code + notes + context)."""
    parts: list[str] = []
    for key in ("vulnerable_code", "why_vulnerable", "full_function", "vuln_name", "description"):
        value = finding.get(key)
        if value:
            parts.append(str(value))
    return "\n".join(parts)[:_MAX_TEXT]


def score_finding(finding: dict) -> Optional[dict]:
    """Score a pipeline finding dict; None when no models are available."""
    if not models_available():
        return None
    text = finding_text(finding)
    if not text.strip():
        return None
    assessment = score_text(text)
    if not assessment:
        return None
    assessment["source"] = "local_ml"
    return assessment