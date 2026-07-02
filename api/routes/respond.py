"""API routes — /api/respond, /api/incidents"""

import uuid
import random
from datetime import datetime, timezone, timedelta
from flask import Blueprint, request, jsonify
from api.controllers.orchestrator import run_playbook, PLAYBOOKS

bp = Blueprint("respond", __name__, url_prefix="/api")

# ─── In-memory incident store (replace with Elasticsearch in production) ──────

_INCIDENTS: list[dict] = []

def _seed_incidents() -> None:
    """Seed demo incidents on first call."""
    labels = [
        ("CRITICAL", "Active DDoS Attack — OT Segment",         "PB-DDOS-RESPONSE",       "10.100.1.5",  "203.0.113.12"),
        ("CRITICAL", "Ransomware Staging Detected",              "PB-RANSOMWARE-CONTAIN",  "10.100.2.1",  "172.16.1.8"),
        ("HIGH",     "SSH Brute Force (490 attempts)",           "PB-BRUTEFORCE-BLOCK",    "192.168.1.20","203.0.113.44"),
        ("HIGH",     "Lateral Movement — IT to OT via SMB",     "PB-LATERAL-INVESTIGATE", "192.168.5.12","10.100.3.4"),
        ("MEDIUM",   "Anomalous DNS beacon from SCADA host",     "PB-GENERIC-ALERT",       "10.100.2.5",  "8.8.8.8"),
    ]
    statuses = ["ACTIVE", "ACTIVE", "INVESTIGATING", "INVESTIGATING", "CONTAINED"]
    now = datetime.now(timezone.utc)

    for i, ((sev, title, pb_id, src, dst), status) in enumerate(zip(labels, statuses)):
        _INCIDENTS.append({
            "id":           f"INC-{str(1000 + i).zfill(4)}",
            "title":        title,
            "severity":     sev,
            "status":       status,
            "source_ip":    src,
            "dest_ip":      dst,
            "playbook_id":  pb_id,
            "created_at":   (now - timedelta(minutes=random.randint(2, 120))).isoformat(),
            "updated_at":   now.isoformat(),
            "mitre_tactic": PLAYBOOKS[pb_id]["name"] if pb_id in PLAYBOOKS else "Unknown",
            "timeline":     [],
        })

_seed_incidents()


# ─── Routes ───────────────────────────────────────────────────────────────────

@bp.get("/incidents")
def list_incidents():
    """List active incidents with optional severity filter."""
    severity = request.args.get("severity", "").upper()
    status   = request.args.get("status",   "").upper()
    page     = int(request.args.get("page",  1))
    per_page = int(request.args.get("limit", 20))

    incidents = _INCIDENTS[:]
    if severity: incidents = [i for i in incidents if i["severity"] == severity]
    if status:   incidents = [i for i in incidents if i["status"]   == status]

    total  = len(incidents)
    start  = (page - 1) * per_page
    paged  = incidents[start : start + per_page]

    return jsonify({"total": total, "page": page, "per_page": per_page, "incidents": paged}), 200


@bp.get("/incidents/<incident_id>")
def get_incident(incident_id: str):
    """Get a single incident by ID."""
    inc = next((i for i in _INCIDENTS if i["id"] == incident_id), None)
    if not inc:
        return jsonify({"error": f"Incident {incident_id} not found"}), 404
    return jsonify(inc), 200


@bp.post("/respond")
@bp.post("/playbook/run")
def respond():
    """
    Trigger a SOAR playbook for an incident.

    Request body:
    {
      "incident_id": "INC-1001",        <- optional, to attach result to incident
      "playbook_id": "PB-DDOS-RESPONSE",
      "context": {
        "source_ip": "203.0.113.12",
        "dest_ip":   "10.100.1.5"
      }
    }
    """
    body        = request.get_json(silent=True) or {}
    playbook_id = body.get("playbook_id")
    context     = body.get("context", {})
    incident_id = body.get("incident_id")

    if not playbook_id:
        return jsonify({"error": "playbook_id is required"}), 400

    result = run_playbook(playbook_id, context)

    # Attach timeline entry to incident if provided
    if incident_id:
        inc = next((i for i in _INCIDENTS if i["id"] == incident_id), None)
        if inc:
            inc["timeline"].append({
                "timestamp":   datetime.now(timezone.utc).isoformat(),
                "event":       f"Playbook {playbook_id} executed",
                "execution_id": result.get("execution_id", ""),
            })
            inc["updated_at"] = datetime.now(timezone.utc).isoformat()

    return jsonify(result), 200


@bp.get("/playbooks")
def list_playbooks():
    """List all available playbooks."""
    summary = [
        {
            "id":          pb["id"],
            "name":        pb["name"],
            "severity":    pb["severity"],
            "triggers":    pb["triggers"],
            "description": pb["description"],
            "action_count": len(pb["actions"]),
        }
        for pb in PLAYBOOKS.values()
    ]
    return jsonify({"playbooks": summary}), 200
