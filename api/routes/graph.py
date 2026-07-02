"""API routes — /api/graph"""

import random
from flask import Blueprint, request, jsonify

bp = Blueprint("graph", __name__, url_prefix="/api/graph")

# ─── Seed attack-path graph data ──────────────────────────────────────────────
# In production: query Neo4j with Cypher and return D3-compatible JSON.
# Format is intentionally D3.js force-directed graph compatible.

NODES = [
    # Attacker nodes
    {"id": "ext-1",   "label": "203.0.113.12",  "group": "external",  "type": "attacker",  "severity": "CRITICAL", "x": -400, "y": 0},
    {"id": "ext-2",   "label": "203.0.113.44",  "group": "external",  "type": "attacker",  "severity": "HIGH",     "x": -380, "y": 120},

    # IT Zone
    {"id": "it-fw",   "label": "IT Firewall",   "group": "it",        "type": "firewall",  "severity": "MEDIUM",   "x": -200, "y": 0},
    {"id": "it-srv1", "label": "192.168.1.20",  "group": "it",        "type": "server",    "severity": "HIGH",     "x": -100, "y": -80},
    {"id": "it-srv2", "label": "192.168.5.12",  "group": "it",        "type": "server",    "severity": "HIGH",     "x": -100, "y": 80},
    {"id": "it-ws1",  "label": "192.168.2.11",  "group": "it",        "type": "workstation","severity": "LOW",     "x": -50,  "y": -140},

    # DMZ
    {"id": "dmz-lb",  "label": "Load Balancer", "group": "dmz",       "type": "network",   "severity": "MEDIUM",   "x": -280, "y": -80},

    # OT Zone
    {"id": "ot-gw",   "label": "OT Gateway",    "group": "ot",        "type": "gateway",   "severity": "HIGH",     "x": 80,   "y": 0},
    {"id": "ot-plc1", "label": "SCADA-CTRL-01", "group": "ot",        "type": "plc",       "severity": "CRITICAL", "x": 200,  "y": -80},
    {"id": "ot-rtu",  "label": "RTU-GW-04",     "group": "ot",        "type": "rtu",       "severity": "HIGH",     "x": 200,  "y": 80},
    {"id": "ot-hmi",  "label": "HMI-STATION-2", "group": "ot",        "type": "hmi",       "severity": "HIGH",     "x": 320,  "y": 0},

    # IoT Zone
    {"id": "iot-hub", "label": "Sensor-Hub-B",  "group": "iot",       "type": "iot",       "severity": "MEDIUM",   "x": 200,  "y": 160},
    {"id": "iot-s1",  "label": "172.16.1.2",    "group": "iot",       "type": "sensor",    "severity": "LOW",      "x": 320,  "y": 160},
]

LINKS = [
    # Attacker → IT
    {"source": "ext-1",   "target": "it-fw",   "type": "attack",    "label": "DDoS T1498",         "severity": "CRITICAL", "weight": 3},
    {"source": "ext-2",   "target": "it-srv1", "type": "attack",    "label": "SSH BruteForce T1110","severity": "HIGH",     "weight": 2},
    {"source": "ext-1",   "target": "dmz-lb",  "type": "attack",    "label": "SYN Flood",           "severity": "CRITICAL", "weight": 3},

    # IT internal
    {"source": "dmz-lb",  "target": "it-fw",   "type": "flow",      "label": "Traffic",             "severity": "INFO",     "weight": 1},
    {"source": "it-fw",   "target": "it-srv1", "type": "flow",      "label": "Allowed",             "severity": "INFO",     "weight": 1},
    {"source": "it-fw",   "target": "it-srv2", "type": "flow",      "label": "Allowed",             "severity": "INFO",     "weight": 1},
    {"source": "it-srv1", "target": "it-ws1",  "type": "flow",      "label": "Auth",                "severity": "LOW",      "weight": 1},

    # Lateral movement IT → OT
    {"source": "it-srv2", "target": "ot-gw",   "type": "lateral",   "label": "SMB Relay T1021",     "severity": "HIGH",     "weight": 2},
    {"source": "it-ws1",  "target": "ot-gw",   "type": "lateral",   "label": "RDP T1021",           "severity": "MEDIUM",   "weight": 2},

    # OT internal
    {"source": "ot-gw",   "target": "ot-plc1", "type": "flow",      "label": "MODBUS",              "severity": "INFO",     "weight": 1},
    {"source": "ot-gw",   "target": "ot-rtu",  "type": "flow",      "label": "DNP3",                "severity": "INFO",     "weight": 1},
    {"source": "ot-gw",   "target": "ot-hmi",  "type": "flow",      "label": "OPC-UA",              "severity": "INFO",     "weight": 1},

    # Ransomware propagation
    {"source": "it-srv2", "target": "ot-plc1", "type": "attack",    "label": "Ransomware T1486",    "severity": "CRITICAL", "weight": 3},
    {"source": "ot-gw",   "target": "iot-hub", "type": "lateral",   "label": "Spoofing T1036",      "severity": "MEDIUM",   "weight": 2},
    {"source": "iot-hub", "target": "iot-s1",  "type": "flow",      "label": "Beacon",              "severity": "LOW",      "weight": 1},
]


@bp.get("/attack-paths")
def attack_paths():
    """
    Return D3.js force-directed graph data of the current attack topology.
    Optionally filter by minimum severity.

    Query params:
      severity_min: INFO | LOW | MEDIUM | HIGH | CRITICAL  (default: INFO)
    """
    sev_order = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    min_sev   = request.args.get("severity_min", "INFO").upper()
    min_rank  = sev_order.get(min_sev, 0)

    filtered_links = [
        lnk for lnk in LINKS
        if sev_order.get(lnk["severity"], 0) >= min_rank
    ]

    # Only include nodes connected by filtered links
    connected_ids = {lnk["source"] for lnk in filtered_links} | {lnk["target"] for lnk in filtered_links}
    filtered_nodes = [n for n in NODES if n["id"] in connected_ids]

    return jsonify({
        "nodes": filtered_nodes,
        "links": filtered_links,
        "stats": {
            "total_nodes":    len(filtered_nodes),
            "total_edges":    len(filtered_links),
            "critical_paths": sum(1 for l in filtered_links if l["severity"] == "CRITICAL"),
            "lateral_moves":  sum(1 for l in filtered_links if l["type"] == "lateral"),
        },
    }), 200


@bp.post("/correlate")
def correlate():
    """
    Correlate a list of alert IDs into an attack graph.

    Request body:
    { "alert_ids": ["INC-1001", "INC-1002"] }
    """
    body      = request.get_json(silent=True) or {}
    alert_ids = body.get("alert_ids", [])

    if not alert_ids:
        return jsonify({"error": "alert_ids required"}), 400

    # Stub: return all graph data (production: Cypher query on Neo4j)
    return jsonify({
        "correlated_alerts": alert_ids,
        "graph": {"nodes": NODES, "links": LINKS},
        "attack_chain_length": random.randint(3, len(LINKS)),
        "blast_radius": {
            "it_hosts_at_risk": 3,
            "ot_hosts_at_risk": 4,
            "iot_hosts_at_risk": 2,
        },
    }), 200


@bp.get("/topology")
def topology():
    """
    Return the full network topology with enhanced node metadata.
    Used by the 3D Attack Graph visualizer page.

    Response schema:
    {
      "nodes": [{ id, label, group, type, severity, zone, ip, risk_score, compromised }],
      "edges": [{ source, target, type, label, severity, active }],
      "summary": { total_nodes, compromised_count, active_attacks }
    }
    """
    enhanced_nodes = []
    for n in NODES:
        zone = n["group"].upper()
        risk_map = {"CRITICAL": 0.95, "HIGH": 0.75, "MEDIUM": 0.50, "LOW": 0.20, "INFO": 0.05}
        compromised = n["severity"] in ("CRITICAL", "HIGH") and n["group"] in ("it", "ot")
        enhanced_nodes.append({
            **n,
            "zone":         zone,
            "ip":           n["label"] if n["label"][0].isdigit() else f"10.{hash(n['id']) % 200}.{hash(n['label']) % 255}.{hash(n['type']) % 254}",
            "risk_score":   round(risk_map.get(n["severity"], 0.3) + random.uniform(-0.05, 0.05), 2),
            "compromised":  compromised,
            "open_incidents": random.randint(0, 3) if compromised else 0,
        })

    enhanced_edges = []
    for lnk in LINKS:
        enhanced_edges.append({
            **lnk,
            "active":    lnk["type"] in ("attack", "lateral"),
            "animated":  lnk["severity"] in ("CRITICAL", "HIGH"),
            "bandwidth": random.randint(100, 10000),
        })

    compromised_count = sum(1 for n in enhanced_nodes if n["compromised"])
    active_attacks    = sum(1 for e in enhanced_edges if e["active"])

    return jsonify({
        "nodes":   enhanced_nodes,
        "edges":   enhanced_edges,
        "summary": {
            "total_nodes":      len(enhanced_nodes),
            "compromised_count": compromised_count,
            "active_attacks":   active_attacks,
            "zones": {
                "it":  sum(1 for n in enhanced_nodes if n["group"] == "it"),
                "ot":  sum(1 for n in enhanced_nodes if n["group"] == "ot"),
                "iot": sum(1 for n in enhanced_nodes if n["group"] == "iot"),
                "external": sum(1 for n in enhanced_nodes if n["group"] == "external"),
            },
        },
    }), 200


@bp.post("/isolate")
def isolate_node():
    """
    Simulate isolating a network node via SOAR.

    Request: { "node_id": "ot-plc1", "reason": "Ransomware staging" }
    Response: { "status": "ISOLATED", "playbook_execution": { ... } }
    """
    from datetime import timedelta

    body    = request.get_json(silent=True) or {}
    node_id = body.get("node_id")
    reason  = body.get("reason", "Manual isolation requested")

    if not node_id:
        return jsonify({"error": "node_id is required"}), 400

    node = next((n for n in NODES if n["id"] == node_id), None)
    if not node:
        return jsonify({"error": f"Node '{node_id}' not found"}), 404

    now = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
    steps = [
        {"step": 1, "action": "Identify switch port",         "status": "COMPLETE", "duration_ms": 120},
        {"step": 2, "action": "Push ACL block rule",          "status": "COMPLETE", "duration_ms": 340},
        {"step": 3, "action": "Revoke active sessions",       "status": "COMPLETE", "duration_ms": 210},
        {"step": 4, "action": "Snapshot memory for forensics","status": "COMPLETE", "duration_ms": 880},
        {"step": 5, "action": "Notify SOC analyst",           "status": "COMPLETE", "duration_ms": 55},
    ]
    total_ms = sum(s["duration_ms"] for s in steps)

    return jsonify({
        "status":  "ISOLATED",
        "node_id": node_id,
        "node_label": node["label"],
        "reason":  reason,
        "executed_at": now.isoformat(),
        "playbook_execution": {
            "id":          str(__import__("uuid").uuid4()),
            "playbook":    "PB-ISOLATE-ENDPOINT",
            "steps":       steps,
            "total_ms":    total_ms,
            "success":     True,
        },
    }), 200

