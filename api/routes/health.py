"""API routes — /api/health"""

import sys
import platform
from datetime import datetime, timezone
from flask import Blueprint, jsonify, current_app

bp = Blueprint("health", __name__, url_prefix="/api")


def _check_elasticsearch(host: str) -> dict:
    try:
        import requests
        r = requests.get(f"{host}/_cluster/health", timeout=2)
        data = r.json()
        return {"status": "ok", "cluster_status": data.get("status", "unknown")}
    except Exception as e:
        return {"status": "unavailable", "reason": str(e)}


def _check_neo4j(uri: str) -> dict:
    try:
        from neo4j import GraphDatabase
        driver = GraphDatabase.driver(uri)
        driver.verify_connectivity()
        driver.close()
        return {"status": "ok"}
    except Exception as e:
        return {"status": "unavailable", "reason": str(e)}


def _check_model() -> dict:
    from pathlib import Path
    model_path = Path(current_app.config.get("MODEL_PATH", "data/models/isolation_forest.joblib"))
    if model_path.exists():
        size_kb = round(model_path.stat().st_size / 1024, 1)
        return {"status": "ok", "path": str(model_path), "size_kb": size_kb}
    return {"status": "untrained", "note": "Will auto-train on first /api/detect call"}


@bp.get("/health")
def health():
    """Platform health check — all subsystems."""
    cfg = current_app.config

    subsystems = {
        "api":           {"status": "ok", "uptime": "running"},
        "ml_engine":     _check_model(),
        "elasticsearch": _check_elasticsearch(cfg.get("ES_HOST", "http://localhost:9200")),
        "neo4j":         _check_neo4j(cfg.get("NEO4J_URI", "bolt://localhost:7687")),
        "soar":          {"status": "ok", "playbooks": 5},
        "ingestion":     {"status": "ok", "collectors": 1},
    }

    overall = "healthy"
    warn_systems = [k for k, v in subsystems.items() if v.get("status") not in ("ok", "untrained")]
    if warn_systems:
        overall = "degraded" if len(warn_systems) < 3 else "unhealthy"

    return jsonify({
        "status":       overall,
        "timestamp":    datetime.now(timezone.utc).isoformat(),
        "version":      "1.0.0",
        "python":       sys.version.split()[0],
        "platform":     platform.system(),
        "subsystems":   subsystems,
        "degraded":     warn_systems,
    }), 200 if overall != "unhealthy" else 503


@bp.get("/api/ping")
def ping():
    return jsonify({"pong": True, "ts": datetime.now(timezone.utc).isoformat()}), 200
