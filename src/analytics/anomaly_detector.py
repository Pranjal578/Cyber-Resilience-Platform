"""
Anomaly Detector — IsolationForest-based engine.

Usage:
    # Train and save a model from synthetic data:
    python -m src.analytics.anomaly_detector --generate-and-train --count 500

    # Score a single CSV:
    python -m src.analytics.anomaly_detector --score-csv data/processed/synthetic_events.csv
"""

import argparse
import json
import logging
import os
from pathlib import Path
from typing import Any

import numpy as np

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

# Feature columns expected in UES ml.features dict (matches dataset_preprocessor.py)
FEATURE_VECTOR_KEYS = [
    "pkt_size_mean", "pkt_size_std", "flow_duration", "flow_bytes_per_sec",
    "flow_pkts_per_sec", "iat_mean", "iat_std", "tcp_flags",
    "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes",
    "ttl", "tcp_window", "signal_strength", "inter_arrival_ms",
    "pkt_count", "byte_count", "duration_ms",
]


def _extract_vector(event: dict[str, Any]) -> list[float]:
    """Extract flat numeric feature vector from a UES event."""
    feats = event.get("ml", {}).get("features", {})
    return [float(feats.get(k, 0.0)) for k in FEATURE_VECTOR_KEYS]


class IsolationForestDetector:
    """
    Thin wrapper around sklearn IsolationForest for anomaly detection.

    Scores are normalized to [0, 1] where higher = more anomalous.
    """

    def __init__(
        self,
        n_estimators: int = 200,
        contamination: float = 0.08,
        random_state: int = 42,
    ) -> None:
        from sklearn.ensemble import IsolationForest
        from sklearn.preprocessing import RobustScaler

        self.model   = IsolationForest(
            n_estimators=n_estimators,
            contamination=contamination,
            random_state=random_state,
            n_jobs=-1,
        )
        self.scaler  = RobustScaler()
        self._fitted = False

    # ── Training ──────────────────────────────────────────────────────────────

    def train(self, events: list[dict[str, Any]]) -> "IsolationForestDetector":
        """Train on a list of UES events. Returns self for chaining."""
        if not events:
            raise ValueError("Cannot train on empty event list")

        X = np.array([_extract_vector(e) for e in events], dtype=np.float32)
        X = self.scaler.fit_transform(X)
        self.model.fit(X)
        self._fitted = True
        logger.info("IsolationForest trained on %d events (%d features)", len(events), X.shape[1])
        return self

    # ── Scoring ───────────────────────────────────────────────────────────────

    def score(self, event: dict[str, Any]) -> float:
        """
        Score a single UES event.
        Returns anomaly score in [0, 1] — higher = more anomalous.
        Raises RuntimeError if the model has not been trained.
        """
        if not self._fitted:
            raise RuntimeError("Model not fitted — call train() first or load from disk.")

        vec = np.array([_extract_vector(event)], dtype=np.float32)
        vec = self.scaler.transform(vec)

        # IsolationForest.score_samples returns negative anomaly score;
        # we negate and normalize to [0, 1] using tanh rescaling.
        raw = float(self.model.score_samples(vec)[0])       # typically in [-1, 0]
        normalized = float(np.clip((-raw) * 1.2, 0.0, 1.0))  # map to [0, 1]
        return round(normalized, 4)

    def predict(self, event: dict[str, Any]) -> int:
        """Returns 1 (anomaly) or 0 (normal)."""
        if not self._fitted:
            raise RuntimeError("Model not fitted.")
        vec = np.array([_extract_vector(event)], dtype=np.float32)
        vec = self.scaler.transform(vec)
        return int(self.model.predict(vec)[0] == -1)

    def batch_score(self, events: list[dict[str, Any]]) -> list[float]:
        """Score a list of UES events. Returns a list of anomaly scores."""
        if not self._fitted:
            raise RuntimeError("Model not fitted.")
        X = np.array([_extract_vector(e) for e in events], dtype=np.float32)
        X = self.scaler.transform(X)
        raws = self.model.score_samples(X)
        return [round(float(np.clip((-r) * 1.2, 0.0, 1.0)), 4) for r in raws]

    # ── Persistence ───────────────────────────────────────────────────────────

    def save(self, path: str) -> None:
        """Persist model + scaler to a joblib file."""
        import joblib

        Path(path).parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"model": self.model, "scaler": self.scaler}, path)
        logger.info("Model saved → %s", path)

    @classmethod
    def load(cls, path: str) -> "IsolationForestDetector":
        """Load a previously saved model."""
        import joblib

        payload = joblib.load(path)
        instance = cls.__new__(cls)
        instance.model   = payload["model"]
        instance.scaler  = payload["scaler"]
        instance._fitted = True
        logger.info("Model loaded ← %s", path)
        return instance

    @classmethod
    def load_or_train(
        cls,
        model_path: str,
        events: list[dict[str, Any]] | None = None,
    ) -> "IsolationForestDetector":
        """
        Load model from `model_path` if it exists; otherwise train from `events`
        and save the resulting model.
        """
        if os.path.exists(model_path):
            return cls.load(model_path)
        if not events:
            raise ValueError("Model file not found and no events provided for training.")
        instance = cls().train(events)
        instance.save(model_path)
        return instance


# ─── CLI ──────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="IsolationForest anomaly detector for the Cyber Resilience Platform"
    )
    parser.add_argument("--generate-and-train", action="store_true",
                        help="Generate synthetic data, train, and save a model")
    parser.add_argument("--count", type=int, default=500,
                        help="Number of synthetic events for training (default: 500)")
    parser.add_argument("--model-path", type=str, default="data/models/isolation_forest.joblib",
                        help="Path to save/load the model")
    parser.add_argument("--score-csv", type=str, default="",
                        help="Path to a processed CSV to score")
    args = parser.parse_args()

    if args.generate_and_train:
        from src.ingestion.dataset_preprocessor import SyntheticDataGenerator

        logger.info("Generating %d synthetic events …", args.count)
        gen    = SyntheticDataGenerator()
        events = gen.generate(count=args.count)
        det    = IsolationForestDetector()
        det.train(events)
        det.save(args.model_path)

        # Quick self-test on 10 events
        sample = events[:10]
        scores = det.batch_score(sample)
        logger.info("Sample anomaly scores: %s", [round(s, 3) for s in scores])

    elif args.score_csv:
        import pandas as pd

        if not os.path.exists(args.model_path):
            logger.error("Model not found at %s — run with --generate-and-train first.", args.model_path)
            return

        det = IsolationForestDetector.load(args.model_path)
        df  = pd.read_csv(args.score_csv)
        logger.info("Loaded %d rows from %s", len(df), args.score_csv)

        # Wrap CSV rows in minimal UES structure for scoring
        events = [
            {"ml": {"features": {k: float(row.get(k, 0)) for k in FEATURE_VECTOR_KEYS}}}
            for _, row in df.iterrows()
        ]
        scores = det.batch_score(events)
        df["anomaly_score"] = scores
        df["is_anomaly"]    = [s > 0.6 for s in scores]

        out_path = args.score_csv.replace(".csv", "_scored.csv")
        df.to_csv(out_path, index=False)
        logger.info("Scored CSV saved → %s (%d anomalies detected)",
                    out_path, df["is_anomaly"].sum())
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
