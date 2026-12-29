"""Train local ML models on the VOS vulnerability knowledge base.

The knowledge base ships ~454K CVEs (description, severity, CWE-derived
vulnerability_type, exploit_available) plus ~46K ExploitDB-style exploit
entries. This module trains three lightweight, CPU-only classifiers on that
data so the pipeline can recognise vulnerability types, calibrate severity
and estimate exploitability INSTANTLY and locally — no LLM round-trip, no
GPU, constant memory:

  * vuln_type       — description -> VOS vulnerability category (~15 classes)
  * severity        — description -> LOW/MEDIUM/HIGH/CRITICAL
  * exploitability  — description -> public exploit available (rare class,
                      ~1.2% positives; evaluated with PR-AUC and flagged
                      "weak" in metadata when the signal is thin)

Memory-safety design (8 GB RAM / no GPU target):
  * HashingVectorizer (stateless, O(1) memory — no vocabulary is ever fitted)
  * SGDClassifier.partial_fit over keyset-paginated SQLite chunks
  * deterministic 10% holdout by cve_id hash — never trained on
  * single process, no multiprocessing, no dense matrices

Artifacts are written to ~/.vos/models/ (outside the repository; models are
regenerable artifacts, not source).
"""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Optional

logger = logging.getLogger(__name__)

MODELS_DIR = Path.home() / ".vos" / "models"
DEFAULT_DB = Path(__file__).resolve().parents[2] / "knowledge_base" / "output" / "vulnerability_kb.db"

CHUNK_SIZE = 4096
N_FEATURES = 1 << 17  # 131072 hashed features — O(1) memory, no vocab fit
MAX_TEXT_CHARS = 2000
HOLDOUT_MOD = 10  # cve_id hash % 10 == 0 -> holdout
RANDOM_STATE = 42

MODEL_FILES = {
    "type": "vuln_type_model.joblib",
    "severity": "severity_model.joblib",
    "exploitability": "exploitability_model.joblib",
}
META_FILE = "training_meta.json"


# =============================================================================
# Label taxonomy: 760 CWE-style vulnerability_type strings -> VOS categories
# =============================================================================

_TAXONOMY_EXACT: dict[str, set[str]] = {
    "xss": {
        "cross-site scripting",
        "improper neutralization of input during web page generation",
    },
    "sql_injection": {
        "sql injection",
        "improper neutralization of special elements used in an sql command",
    },
    "command_injection": {
        "command injection",
        "improper neutralization of special elements used in an os command",
        "improper neutralization of special elements used in a command",
    },
    "path_traversal": {
        "path traversal",
        "improper limitation of a pathname to a restricted directory",
        "improper control of filename for include/require statement in php program",
        "external control of file name or path",
        "improper input validation of the filename",
    },
    "ssrf": {"server-side request forgery", "ssrf"},
    "csrf": {"cross-site request forgery", "csrf"},
    "unsafe_deserialization": {
        "deserialization of untrusted data",
        "insecure deserialization",
    },
    "file_upload": {"unrestricted upload of file with dangerous type", "unrestricted file upload"},
    "code_injection": {
        "improper control of generation of code",
        "code injection",
    },
    "open_redirect": {"url redirection to untrusted site", "open redirect"},
    "xxe": {"improper restriction of xml external entity reference", "xxe"},
    "information_disclosure": {
        "exposure of sensitive information to an unauthorized actor",
        "information exposure",
        "download of code without integrity check",
    },
    "broken_access_control": {
        "missing authorization",
        "incorrect authorization",
        "improper authorization",
        "improper access control",
        "authorization bypass through user-controlled key",
        "missing authentication for critical functionality",
        "improper authentication",
        "improper privilege management",
    },
    "memory_corruption": {
        "buffer overflow",
        "heap-based buffer overflow",
        "stack-based buffer overflow",
        "use after free",
        "out-of-bounds read",
        "out-of-bounds write",
        "buffer copy without checking size of input",
        "integer overflow or wraparound",
        "null pointer dereference",
        "improper restriction of operations within the bounds of a memory buffer",
        "write-off pointer error",
        "double free",
    },
    "denial_of_service": {
        "uncontrolled resource consumption",
        "allocation of resources without limits or throttling",
        "reachable assertion",
    },
}

_TAXONOMY_KEYWORDS: list[tuple[str, tuple[str, ...]]] = [
    ("xss", ("cross-site scripting", "cross site scripting", "web page generation", "script injection", "xss")),
    ("sql_injection", ("sql injection", "sql command", "sqli")),
    ("command_injection", ("os command", "command injection", "shell injection", "remote command")),
    ("code_injection", ("code injection", "generation of code", "code evaluation")),
    ("path_traversal", ("path traversal", "directory traversal", "pathname", "file inclusion", "local file", "filename", "file name")),
    ("ssrf", ("server-side request forgery", "ssrf")),
    ("csrf", ("cross-site request forgery", "csrf")),
    ("unsafe_deserialization", ("deserialization", "deserialize", "object injection", "pickle")),
    ("file_upload", ("file upload", "unrestricted upload", "dangerous type", "uploaded file")),
    ("open_redirect", ("redirection", "redirect", "untrusted site")),
    ("xxe", ("xml external entity", "xxe")),
    ("information_disclosure", ("sensitive information", "information disclosure", "information exposure", "credential disclosure", "leak")),
    ("broken_access_control", ("authorization", "authentication", "access control", "privilege", "idor", "user-controlled key")),
    ("memory_corruption", ("buffer overflow", "buffer overrun", "use-after-free", "use after free", "out-of-bounds", "heap", "stack-based", "memory buffer", "integer overflow", "null pointer", "double free", "pointer error", "memory corruption")),
    ("denial_of_service", ("resource consumption", "resource exhaustion", "denial of service", "deadlock", "assertion", "throttling", "cpu consumption", "memory consumption")),
]

VOS_CATEGORIES = sorted(
    set(_TAXONOMY_EXACT.keys()) | {c for c, _ in _TAXONOMY_KEYWORDS}
)


def map_vuln_type(raw: Optional[str]) -> Optional[str]:
    """Map a CWE-style vulnerability_type string to a VOS category.

    Returns None for Unknown/empty (excluded from type training).
    """
    if not raw or str(raw).strip().lower() in ("", "unknown"):
        return None
    lowered = str(raw).strip().lower()
    for category, labels in _TAXONOMY_EXACT.items():
        if lowered in labels:
            return category
    for category, keywords in _TAXONOMY_KEYWORDS:
        if any(kw in lowered for kw in keywords):
            return category
    return "other"


VALID_SEVERITIES = ("low", "medium", "high", "critical")


def map_severity(raw: Optional[str]) -> Optional[str]:
    """Normalize severity; None for UNKNOWN/empty (excluded from training)."""
    if not raw:
        return None
    value = str(raw).strip().lower()
    if value in VALID_SEVERITIES:
        return value
    return None


def _map_exploit_available(raw: Any) -> Optional[str]:
    if raw is None or raw == "":
        return None
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return None
    return "1" if value == 1 else "0"


# =============================================================================
# Data streaming
# =============================================================================

def _holdout(cve_id: str) -> bool:
    """Deterministic 10% holdout keyed on the CVE id."""
    digest = hashlib.sha1(str(cve_id).encode("utf-8", "ignore")).hexdigest()
    return int(digest, 16) % HOLDOUT_MOD == 0


def _stream(
    db_path: Path,
    columns_sql: str,
    where: str,
    chunk_size: int = CHUNK_SIZE,
    limit: Optional[int] = None,
) -> Iterator[list[tuple]]:
    """Keyset-paginated streaming over cve_entries — never loads the table."""
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        last_rowid = 0
        emitted = 0
        while True:
            remaining = None if limit is None else limit - emitted
            if remaining is not None and remaining <= 0:
                return
            fetch = chunk_size if remaining is None else min(chunk_size, remaining)
            sql = (
                f"SELECT rowid, {columns_sql} FROM cve_entries "
                f"WHERE rowid > ? AND {where} ORDER BY rowid LIMIT ?"
            )
            rows = conn.execute(sql, (last_rowid, fetch)).fetchall()
            if not rows:
                return
            last_rowid = rows[-1][0]
            emitted += len(rows)
            yield rows
            if len(rows) < fetch:
                return
    finally:
        conn.close()


def _clean_text(value: Any) -> str:
    text = str(value or "").strip()
    return text[:MAX_TEXT_CHARS]


def _label_counts(db_path: Path, label_col: str, mapper) -> dict[str, int]:
    """SQL GROUP BY pass: distinct raw labels -> mapped VOS label counts.

    Weights are ratios, so exact train/holdout partitioning of the counts is
    unnecessary — this keeps the vocabulary pass at O(distinct labels).
    """
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        counts: dict[str, int] = {}
        for raw, n in conn.execute(
            f"SELECT {label_col}, COUNT(*) FROM cve_entries "
            f"WHERE {label_col} IS NOT NULL AND {label_col} != '' "
            f"GROUP BY {label_col}"
        ):
            label = mapper(raw)
            if label is None:
                continue
            counts[label] = counts.get(label, 0) + int(n)
        return counts
    finally:
        conn.close()


def _balanced_weights(
    counts: dict[str, int], labels: list[str], label_to_idx: dict[str, int]
) -> dict:
    """Class weights keyed by integer class index (matches partial_fit classes)."""
    total = sum(counts.values())
    n = len(labels)
    if total == 0 or n == 0:
        return "balanced"
    return {
        label_to_idx[label]: total / (n * max(counts.get(label, 1), 1))
        for label in labels
    }


# =============================================================================
# Training
# =============================================================================

def _build_vectorizer():
    from sklearn.feature_extraction.text import HashingVectorizer

    return HashingVectorizer(
        n_features=N_FEATURES,
        alternate_sign=False,  # signed hashing hurts log-loss linear models
        analyzer="word",
        ngram_range=(1, 2),
        lowercase=True,
        norm="l2",
    )


def _train_one(
    db_path: Path,
    label_col: str,
    mapper,
    kind: str,
    limit: Optional[int] = None,
    epochs: int = 2,
    progress=None,
) -> tuple[dict, dict]:
    """Shared streaming training loop. Returns (artifact, metrics)."""
    import numpy as np
    from sklearn.linear_model import SGDClassifier
    from sklearn.metrics import (
        accuracy_score,
        average_precision_score,
        f1_score,
        precision_recall_fscore_support,
    )

    started = time.time()

    # Vocabulary pass (SQL GROUP BY — cheap, O(distinct labels)).
    counts = _label_counts(db_path, label_col, mapper)
    if not counts:
        raise ValueError(f"No trainable labels for model '{kind}'")
    labels = sorted(counts)
    label_to_idx = {label: i for i, label in enumerate(labels)}
    classes = np.arange(len(labels))
    class_weight = _balanced_weights(counts, labels, label_to_idx)

    vectorizer = _build_vectorizer()
    model = SGDClassifier(
        loss="log_loss",
        alpha=1e-6,
        class_weight=class_weight,
        random_state=RANDOM_STATE,
    )

    n_train = 0
    holdout_true: list[int] = []
    holdout_pred: list[int] = []
    holdout_pos_score: list[float] = []
    pos_idx = label_to_idx.get("1", len(labels) - 1) if kind == "exploitability" else None

    where = f"{label_col} IS NOT NULL AND {label_col} != ''"
    total_seen = 0
    for chunk in _stream(db_path, f"cve_id, {label_col}, description", where, limit=limit):
        texts: list[str] = []
        ys: list[int] = []
        holdout_texts: list[str] = []
        holdout_ys: list[int] = []
        for _rowid, cve_id, raw_label, description in chunk:
            label = mapper(raw_label)
            if label is None or label not in label_to_idx:
                continue
            text = _clean_text(description)
            if not text:
                continue
            idx = label_to_idx[label]
            if _holdout(cve_id):
                holdout_texts.append(text)
                holdout_ys.append(idx)
            else:
                texts.append(text)
                ys.append(idx)

        if texts:
            X = vectorizer.transform(texts)
            y = np.asarray(ys)
            for _epoch in range(max(1, epochs)):
                model.partial_fit(X, y, classes=classes)
            n_train += len(texts)

        if holdout_texts:
            Xh = vectorizer.transform(holdout_texts)
            proba = model.predict_proba(Xh)
            preds = np.argmax(proba, axis=1)
            holdout_true.extend(holdout_ys)
            holdout_pred.extend(int(p) for p in preds)
            if pos_idx is not None:
                holdout_pos_score.extend(float(proba[i][pos_idx]) for i in range(len(preds)))

        total_seen += len(chunk)
        if progress:
            progress(total_seen, n_train, len(holdout_true))

    metrics: dict[str, Any] = {
        "kind": kind,
        "labels": labels,
        "n_train": n_train,
        "n_holdout": len(holdout_true),
        "train_seconds": round(time.time() - started, 1),
    }

    if holdout_true:
        yt = np.asarray(holdout_true)
        yp = np.asarray(holdout_pred)
        metrics["holdout_accuracy"] = round(float(accuracy_score(yt, yp)), 4)
        metrics["holdout_macro_f1"] = round(
            float(f1_score(yt, yp, average="macro", zero_division=0)), 4
        )
        if kind == "exploitability" and len(labels) == 2 and holdout_pos_score:
            y_bin = (yt == pos_idx).astype(int)
            metrics["holdout_pr_auc"] = round(
                float(average_precision_score(y_bin, holdout_pos_score)), 4
            )
            precision, recall, f1, _ = precision_recall_fscore_support(
                y_bin, yp == pos_idx, average="binary", zero_division=0
            )
            metrics["positive_precision"] = round(float(precision), 4)
            metrics["positive_recall"] = round(float(recall), 4)
            metrics["positive_f1"] = round(float(f1), 4)
        if len(labels) <= 20:
            p, r, f, sup = precision_recall_fscore_support(
                yt, yp, labels=classes, average=None, zero_division=0
            )
            metrics["per_class"] = {
                label: {
                    "precision": round(float(pp), 3),
                    "recall": round(float(rr), 3),
                    "f1": round(float(ff), 3),
                    "support": int(ss),
                }
                for label, pp, rr, ff, ss in zip(labels, p, r, f, sup)
            }

    artifact = {
        "vectorizer": vectorizer,
        "model": model,
        "labels": labels,
        "label_to_idx": label_to_idx,
        "kind": kind,
    }
    return artifact, metrics


def _save(artifact: dict, metrics: dict, model_key: str) -> Path:
    import joblib

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    path = MODELS_DIR / MODEL_FILES[model_key]
    joblib.dump(artifact, path, compress=3)

    meta_path = MODELS_DIR / META_FILE
    meta: dict[str, Any] = {}
    if meta_path.exists():
        try:
            meta = json.loads(meta_path.read_text())
        except (ValueError, OSError):
            meta = {}
    entry = {
        **metrics,
        "file": str(path),
        "size_bytes": path.stat().st_size,
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    if model_key == "exploitability":
        pr_auc = metrics.get("holdout_pr_auc")
        pos_f1 = metrics.get("positive_f1")
        entry["weak_signal"] = bool(
            (pos_f1 is not None and pos_f1 < 0.30)
            or (pr_auc is not None and pr_auc < 0.55)
        )
    meta[model_key] = entry
    meta_path.write_text(json.dumps(meta, indent=2))
    return path


def train_model(
    model_key: str,
    db_path: Optional[Path] = None,
    limit: Optional[int] = None,
    epochs: int = 2,
    progress=None,
) -> dict:
    """Train one model and persist it. Returns the metrics dict."""
    db = Path(db_path) if db_path else DEFAULT_DB
    if not db.exists():
        raise FileNotFoundError(f"CVE database not found at {db}")

    if model_key == "type":
        artifact, metrics = _train_one(
            db, "vulnerability_type", map_vuln_type, "type",
            limit=limit, epochs=epochs, progress=progress,
        )
    elif model_key == "severity":
        artifact, metrics = _train_one(
            db, "severity", map_severity, "severity",
            limit=limit, epochs=epochs, progress=progress,
        )
    elif model_key == "exploitability":
        artifact, metrics = _train_one(
            db, "exploit_available", _map_exploit_available, "exploitability",
            limit=limit, epochs=epochs, progress=progress,
        )
    else:
        raise ValueError(f"Unknown model key: {model_key}")

    path = _save(artifact, metrics, model_key)
    metrics["path"] = str(path)
    logger.info(
        "[TRAINER] %s trained: n_train=%s holdout_acc=%s (%.1fs) -> %s",
        model_key, metrics.get("n_train"), metrics.get("holdout_accuracy"),
        metrics.get("train_seconds", 0), path,
    )
    return metrics


def train_all(
    models: tuple[str, ...] = ("type", "severity", "exploitability"),
    db_path: Optional[Path] = None,
    limit: Optional[int] = None,
    epochs: int = 2,
    progress=None,
) -> dict[str, dict]:
    results: dict[str, dict] = {}
    for key in models:
        results[key] = train_model(
            key, db_path=db_path, limit=limit, epochs=epochs, progress=progress
        )
    return results


def load_models_meta() -> dict[str, Any]:
    meta_path = MODELS_DIR / META_FILE
    if not meta_path.exists():
        return {}
    try:
        return json.loads(meta_path.read_text())
    except (ValueError, OSError):
        return {}