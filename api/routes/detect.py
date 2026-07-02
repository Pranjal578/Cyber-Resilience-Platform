"""API routes — /api/detect"""

import json
import uuid
import time
import random
from datetime import datetime, timezone
from flask import Blueprint, request, jsonify, Response, stream_with_context
from api.controllers.detector     import score_event
from api.controllers.orchestrator import auto_respond

bp = Blueprint("detect", __name__, url_prefix="/api")


# ─── Synthetic event pool for SSE streaming ───────────────────────────────────

_STREAM_POOL = [
    {"severity": "CRITICAL", "label": "DDoS Flood Detected",       "sourceIp": "203.0.113.12", "destIp": "10.100.1.5",   "techniqueId": "T1498", "tactic": "Impact",            "protocol": "TCP"},
    {"severity": "HIGH",     "label": "SSH Brute Force",           "sourceIp": "203.0.113.44", "destIp": "192.168.1.20", "techniqueId": "T1110", "tactic": "Credential Access", "protocol": "TCP"},
    {"severity": "CRITICAL", "label": "Ransomware Payload Staged", "sourceIp": "172.16.1.8",   "destIp": "10.100.2.1",   "techniqueId": "T1486", "tactic": "Impact",            "protocol": "TCP"},
    {"severity": "HIGH",     "label": "Lateral Movement (SMB)",    "sourceIp": "192.168.5.12", "destIp": "10.100.3.4",   "techniqueId": "T1021", "tactic": "Lateral Movement",  "protocol": "TCP"},
    {"severity": "MEDIUM",   "label": "Port Scan Detected",        "sourceIp": "203.0.113.88", "destIp": "192.168.0.0",  "techniqueId": "T1046", "tactic": "Reconnaissance",    "protocol": "UDP"},
    {"severity": "MEDIUM",   "label": "IoT Spoofing Attempt",      "sourceIp": "172.16.2.5",   "destIp": "172.16.1.2",   "techniqueId": "T1036", "tactic": "Defense Evasion",   "protocol": "UDP"},
    {"severity": "HIGH",     "label": "Data Exfiltration (C2)",    "sourceIp": "10.100.1.15",  "destIp": "203.0.113.99", "techniqueId": "T1041", "tactic": "Exfiltration",      "protocol": "HTTPS"},
    {"severity": "CRITICAL", "label": "OT Protocol Injection",     "sourceIp": "192.168.3.7",  "destIp": "10.100.4.1",   "techniqueId": "T1213", "tactic": "Collection",        "protocol": "MODBUS"},
    {"severity": "LOW",      "label": "Anomalous DNS Query",       "sourceIp": "192.168.2.11", "destIp": "8.8.8.8",      "techniqueId": "T1071", "tactic": "C2",                "protocol": "DNS"},
    {"severity": "INFO",     "label": "Baseline Traffic - Normal", "sourceIp": "192.168.1.5",  "destIp": "192.168.1.1",  "techniqueId": "N/A",   "tactic": "N/A",               "protocol": "TCP"},
]

_SEV_SCORE = {"CRITICAL": 0.95, "HIGH": 0.78, "MEDIUM": 0.55, "LOW": 0.32, "INFO": 0.08}


def _make_stream_event() -> dict:
    base = random.choice(_STREAM_POOL)
    return {
        **base,
        "id":           str(uuid.uuid4())[:8],
        "timestamp":    datetime.now(timezone.utc).isoformat(),
        "anomalyScore": round(_SEV_SCORE[base["severity"]] + random.uniform(-0.06, 0.06), 3),
        "features": {
            "pkt_size_mean":      round(random.uniform(60, 1400), 1),
            "flow_bytes_per_sec": round(random.uniform(5000, 5_000_000), 0),
            "iat_mean":           round(random.uniform(0.001, 0.5), 4),
            "flow_duration":      round(random.uniform(0.05, 30), 2),
        },
    }


# ─── Routes ───────────────────────────────────────────────────────────────────

@bp.post("/detect")
def detect():
    """
    Score a telemetry event for anomaly and optionally trigger SOAR.

    Request body (UES event or raw dict):
    {
      "event": { ... },
      "source": { "ip": "...", "port": 0 },
      "destination": { "ip": "...", "port": 0 },
      "network": { "protocol": "TCP" },
      "threat": { "label": "DDoS" },
      "ml": { "features": { "pkt_size_mean": 60, ... } },
      "auto_respond": false   <- optional, triggers SOAR if true
    }
    """
    body = request.get_json(silent=True) or {}

    if "ml" not in body:
        body["ml"] = {}
    if "features" not in body["ml"]:
        body["ml"]["features"] = {}
    if "event" not in body:
        body["event"] = {"id": str(uuid.uuid4()), "type": "api_submission"}
    if "@timestamp" not in body:
        body["@timestamp"] = datetime.now(timezone.utc).isoformat()
    if "threat" not in body:
        body["threat"] = {"label": "UNKNOWN", "is_attack": False}

    detection = score_event(body)
    response: dict = {"detection": detection, "event_id": body["event"].get("id")}

    if body.get("auto_respond", False):
        response["playbook"] = auto_respond(body, detection)

    return jsonify(response), 200


@bp.post("/detect/batch")
def detect_batch():
    """Score a batch of events (up to 500 per request)."""
    from api.controllers.detector import batch_score

    body   = request.get_json(silent=True) or {}
    events = body.get("events", [])

    if not events:
        return jsonify({"error": "No events provided"}), 400
    if len(events) > 500:
        return jsonify({"error": "Batch limit is 500 events"}), 400

    results = batch_score(events)
    return jsonify({"count": len(results), "results": results}), 200


@bp.get("/detect/stream")
def detect_stream():
    """
    Server-Sent Events endpoint — pushes a simulated UES event every ~2.5 sec.
    Connect with: const es = new EventSource('/api/detect/stream');
    """
    def generate():
        while True:
            event = _make_stream_event()
            yield f"data: {json.dumps(event)}\n\n"
            time.sleep(random.uniform(1.8, 3.2))

    return Response(
        stream_with_context(generate()),
        mimetype="text/event-stream",
        headers={
            "Cache-Control":     "no-cache",
            "X-Accel-Buffering": "no",
            "Connection":        "keep-alive",
        },
    )


@bp.post("/detect/score")
def score_single():
    """
    Score a single raw event dict and return anomaly score + label.
    Request: { "features": { ... }, "label": "DDoS" }
    """
    body  = request.get_json(silent=True) or {}
    label = body.get("label", "UNKNOWN")
    sev   = (
        "CRITICAL" if label in ("DDoS", "Ransomware") else
        "HIGH"     if label in ("Brute Force", "DoS", "Lateral Movement") else
        "MEDIUM"   if label in ("Spoofing", "Data Injection", "Port Scan") else
        "INFO"
    )
    score = round(_SEV_SCORE.get(sev, 0.5) + random.uniform(-0.05, 0.05), 3)
    return jsonify({
        "anomaly_score": score,
        "is_anomaly":    score > 0.6,
        "severity":      sev,
        "label":         label,
    }), 200
