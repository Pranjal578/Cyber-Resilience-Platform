"""API routes — /api/metrics"""

import random
from datetime import datetime, timezone
from flask import Blueprint, jsonify

bp = Blueprint("metrics", __name__, url_prefix="/api/metrics")


@bp.get("/summary")
def summary():
    """
    Return platform KPI summary for dashboard widgets.

    Response:
    {
      "active_incidents": 14,
      "events_per_min": 247,
      "risk_score": 72,
      "mttd_min": 4.2,
      "mttr_min": 18.0,
      "playbooks_run": 38,
      "threats_blocked": 1243,
      "anomaly_rate": 0.073,
      "zone_health": { "it": 0.82, "ot": 0.54, "iot": 0.78 },
      "updated_at": "..."
    }
    """
    # Jitter slightly on each request to simulate live metrics
    return jsonify({
        "active_incidents": random.randint(12, 16),
        "events_per_min":   random.randint(220, 280),
        "risk_score":       random.randint(68, 76),
        "mttd_min":         round(random.uniform(3.8, 4.8), 1),
        "mttr_min":         round(random.uniform(16.0, 21.0), 1),
        "playbooks_run":    random.randint(35, 42),
        "threats_blocked":  random.randint(1200, 1300),
        "anomaly_rate":     round(random.uniform(0.06, 0.09), 3),
        "zone_health": {
            "it":  round(random.uniform(0.78, 0.88), 2),
            "ot":  round(random.uniform(0.48, 0.60), 2),
            "iot": round(random.uniform(0.72, 0.84), 2),
        },
        "severity_counts": {
            "CRITICAL": random.randint(2, 5),
            "HIGH":     random.randint(5, 9),
            "MEDIUM":   random.randint(8, 14),
            "LOW":      random.randint(15, 25),
            "INFO":     random.randint(200, 250),
        },
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }), 200


@bp.get("/timeline")
def timeline():
    """
    Return 24-hour threat count timeline for sparkline charts.
    Response: { "hours": [...], "critical": [...], "high": [...], "medium": [...] }
    """
    hours    = [f"{str(h).zfill(2)}:00" for h in range(24)]
    critical = [random.randint(0, 8)  for _ in range(24)]
    high     = [random.randint(4, 22) for _ in range(24)]
    medium   = [random.randint(8, 35) for _ in range(24)]

    return jsonify({
        "hours":    hours,
        "critical": critical,
        "high":     high,
        "medium":   medium,
    }), 200
