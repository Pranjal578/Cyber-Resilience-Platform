"""
Anomaly Detector Controller.

Wraps the scikit-learn Isolation Forest model with:
  - Event preprocessing (feature extraction)
  - Model lazy-loading with caching
  - Threat scoring and classification
  - Auto-training on synthetic data if no model file exists
"""

import json
import logging
import os
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

logger = logging.getLogger(__name__)

# Feature vector definition — must match dataset_preprocessor.py
FEATURE_KEYS = [
    "pkt_size_mean", "pkt_size_std", "flow_duration", "flow_bytes_per_sec",
    "flow_pkts_per_sec", "iat_mean", "iat_std", "tcp_flags",
    "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes",
    "ttl", "tcp_window", "signal_strength", "inter_arrival_ms",
    "pkt_count", "byte_count", "duration_ms",
]

_model: IsolationForest | None = None
_scaler: StandardScaler | None = None

MODEL_PATH  = Path("data/models/isolation_forest.joblib")
SCALER_PATH = Path("data/models/scaler.joblib")


# ─── Model Loading ────────────────────────────────────────────────────────────

def _load_or_train_model() -> tuple[IsolationForest, StandardScaler]:
    """Load a persisted model or train a fresh one on synthetic data."""
    global _model, _scaler

    if _model is not None and _scaler is not None:
        return _model, _scaler

    if MODEL_PATH.exists() and SCALER_PATH.exists():
        logger.info("Loading persisted model from %s", MODEL_PATH)
        _model  = joblib.load(MODEL_PATH)
        _scaler = joblib.load(SCALER_PATH)
        return _model, _scaler

    logger.warning("No persisted model found — training on synthetic data…")
    _model, _scaler = _train_on_synthetic()
    return _model, _scaler


def _train_on_synthetic() -> tuple[IsolationForest, StandardScaler]:
    """Generate synthetic training data and fit the model."""
    # Lazy import to avoid circular dependency
    from src.ingestion.dataset_preprocessor import SyntheticDataGenerator, extract_feature_vector

    gen    = SyntheticDataGenerator(seed=42)
    events = gen.generate(count=2000)

    X = np.array([extract_feature_vector(e) for e in events])

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    model = IsolationForest(
        n_estimators=200,
        contamination=0.15,   # ~15% anomaly rate in training data
        max_samples="auto",
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X_scaled)

    # Persist
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model,  MODEL_PATH)
    joblib.dump(scaler, SCALER_PATH)
    logger.info("Model trained and saved to %s", MODEL_PATH)

    return model, scaler


# ─── Scoring ──────────────────────────────────────────────────────────────────

def score_event(event: dict[str, Any]) -> dict[str, Any]:
    """
    Score a single UES event for anomaly.

    Returns a dict with:
      anomaly_score   : float [0.0–1.0], higher = more anomalous
      is_anomaly      : bool
      classification  : str  (BENIGN | SUSPICIOUS | ANOMALOUS | CRITICAL)
      confidence      : float [0.0–1.0]
    """
    model, scaler = _load_or_train_model()

    features = event.get("ml", {}).get("features", {})
    x = np.array([[float(features.get(k, 0.0)) for k in FEATURE_KEYS]])

    x_scaled    = scaler.transform(x)
    raw_score   = model.score_samples(x_scaled)[0]   # negative; more negative = more anomalous
    prediction  = model.predict(x_scaled)[0]          # -1 = anomaly, 1 = normal

    # Normalize to [0, 1] — Isolation Forest scores typically range [-0.7, 0.1]
    anomaly_score = float(np.clip((raw_score + 0.7) / 0.8, 0.0, 1.0))
    anomaly_score = 1.0 - anomaly_score   # invert: 1.0 = most anomalous

    is_anomaly = prediction == -1

    if anomaly_score >= 0.80:
        classification = "CRITICAL"
    elif anomaly_score >= 0.60:
        classification = "ANOMALOUS"
    elif anomaly_score >= 0.40:
        classification = "SUSPICIOUS"
    else:
        classification = "BENIGN"

    confidence = abs(anomaly_score - 0.5) * 2.0   # 0 at boundary, 1 at extremes

    return {
        "anomaly_score":  round(anomaly_score, 4),
        "is_anomaly":     is_anomaly,
        "classification": classification,
        "confidence":     round(confidence, 4),
        "raw_score":      round(float(raw_score), 6),
    }


def batch_score(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Score a batch of UES events efficiently."""
    model, scaler = _load_or_train_model()
    from src.ingestion.dataset_preprocessor import extract_feature_vector

    X = np.array([extract_feature_vector(e) for e in events])
    X_scaled  = scaler.transform(X)
    scores    = model.score_samples(X_scaled)
    preds     = model.predict(X_scaled)

    results = []
    for i, (raw_score, pred) in enumerate(zip(scores, preds)):
        anomaly_score  = float(np.clip(1.0 - (raw_score + 0.7) / 0.8, 0.0, 1.0))
        is_anomaly     = pred == -1

        if anomaly_score >= 0.80:   classification = "CRITICAL"
        elif anomaly_score >= 0.60: classification = "ANOMALOUS"
        elif anomaly_score >= 0.40: classification = "SUSPICIOUS"
        else:                       classification = "BENIGN"

        results.append({
            "event_id":      events[i].get("event", {}).get("id", str(i)),
            "anomaly_score": round(anomaly_score, 4),
            "is_anomaly":    is_anomaly,
            "classification": classification,
            "confidence":    round(abs(anomaly_score - 0.5) * 2.0, 4),
        })
    return results
