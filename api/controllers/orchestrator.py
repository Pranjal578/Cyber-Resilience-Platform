"""
SOAR Orchestrator — Playbook Engine.

Maps threat classifications to declarative playbook definitions
and executes action sequences at machine speed.

Playbook actions are stubbed with detailed log output and are
ready for real integrations (firewall APIs, EDR agents, LDAP, etc.).
"""

import logging
import time
import uuid
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger(__name__)

# ─── Playbook Definitions ─────────────────────────────────────────────────────

PLAYBOOKS: dict[str, dict[str, Any]] = {
    "PB-DDOS-RESPONSE": {
        "id":          "PB-DDOS-RESPONSE",
        "name":        "DDoS Mitigation",
        "triggers":    ["DDoS", "DoS"],
        "severity":    "CRITICAL",
        "description": "Automatically mitigates volumetric DDoS attacks at the network edge.",
        "actions": [
            {"type": "block_ip",          "params": {"target": "source_ip", "duration_mins": 60, "layer": "edge_firewall"}},
            {"type": "rate_limit",        "params": {"threshold_mbps": 100, "ports": [80, 443, 53]}},
            {"type": "enable_scrubbing",  "params": {"provider": "upstream_ddos_mitigation"}},
            {"type": "alert_analyst",     "params": {"channel": "pagerduty", "severity": "CRITICAL", "message": "DDoS detected — mitigation active"}},
            {"type": "create_incident",   "params": {"title": "Active DDoS Attack", "auto_assign": True}},
        ],
    },
    "PB-RANSOMWARE-CONTAIN": {
        "id":          "PB-RANSOMWARE-CONTAIN",
        "name":        "Ransomware Containment",
        "triggers":    ["Ransomware"],
        "severity":    "CRITICAL",
        "description": "Isolates affected hosts and preserves forensic evidence.",
        "actions": [
            {"type": "isolate_endpoint",  "params": {"target": "source_host", "method": "network_quarantine"}},
            {"type": "revoke_credential", "params": {"target": "affected_user", "scope": "all_sessions"}},
            {"type": "snapshot_disk",     "params": {"target": "source_host", "reason": "forensics"}},
            {"type": "block_c2",          "params": {"target": "dest_ip", "duration_mins": 1440}},
            {"type": "alert_analyst",     "params": {"channel": "pagerduty", "severity": "CRITICAL", "message": "Ransomware staging detected — host isolated"}},
            {"type": "create_incident",   "params": {"title": "Ransomware Containment", "auto_assign": True}},
        ],
    },
    "PB-BRUTEFORCE-BLOCK": {
        "id":          "PB-BRUTEFORCE-BLOCK",
        "name":        "Brute Force Mitigation",
        "triggers":    ["Brute Force"],
        "severity":    "HIGH",
        "description": "Blocks attacking source and enforces MFA on targeted accounts.",
        "actions": [
            {"type": "block_ip",         "params": {"target": "source_ip", "duration_mins": 120, "layer": "waf"}},
            {"type": "lock_account",     "params": {"target": "dest_user", "reason": "brute_force_detected"}},
            {"type": "enforce_mfa",      "params": {"target": "dest_user", "scope": "next_login"}},
            {"type": "alert_analyst",    "params": {"channel": "slack", "severity": "HIGH", "message": "SSH brute force blocked"}},
            {"type": "create_incident",  "params": {"title": "Brute Force Attempt", "auto_assign": False}},
        ],
    },
    "PB-LATERAL-INVESTIGATE": {
        "id":          "PB-LATERAL-INVESTIGATE",
        "name":        "Lateral Movement Investigation",
        "triggers":    ["Lateral Movement"],
        "severity":    "HIGH",
        "description": "Traces lateral movement path and micro-segments affected network zones.",
        "actions": [
            {"type": "capture_traffic",   "params": {"target": "source_host", "duration_secs": 300}},
            {"type": "segment_network",   "params": {"src_zone": "IT", "dst_zone": "OT", "action": "deny"}},
            {"type": "scan_host",         "params": {"target": "source_host", "type": "ioc_scan"}},
            {"type": "alert_analyst",     "params": {"channel": "slack", "severity": "HIGH", "message": "Lateral movement detected — OT zone isolated"}},
            {"type": "create_incident",   "params": {"title": "Lateral Movement", "auto_assign": True}},
        ],
    },
    "PB-GENERIC-ALERT": {
        "id":          "PB-GENERIC-ALERT",
        "name":        "Generic Threat Alert",
        "triggers":    ["SUSPICIOUS", "ANOMALOUS"],
        "severity":    "MEDIUM",
        "description": "Logs the event and notifies the analyst for manual triage.",
        "actions": [
            {"type": "log_event",      "params": {"target": "elasticsearch", "index": "threats-live"}},
            {"type": "alert_analyst",  "params": {"channel": "teams", "severity": "MEDIUM", "message": "Suspicious activity flagged for triage"}},
            {"type": "create_ticket",  "params": {"system": "jira", "priority": "medium", "auto_assign": False}},
        ],
    },
}


# ─── Action Executors ─────────────────────────────────────────────────────────

def _execute_action(action: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
    """
    Execute a single playbook action.

    Stubs log the action with full context. Replace with real API calls:
      - block_ip        → firewall REST API (Palo Alto, Fortinet, etc.)
      - isolate_endpoint→ EDR agent API (CrowdStrike, SentinelOne, etc.)
      - revoke_credential → LDAP / Azure AD Graph API
      - alert_analyst   → PagerDuty / Slack / Teams webhook
    """
    action_type = action["type"]
    params      = {**action.get("params", {})}

    # Resolve template tokens from context
    for k, v in params.items():
        if isinstance(v, str) and v in context:
            params[k] = context[v]

    start = time.monotonic()

    # Simulate execution (replace each branch with real integration)
    if action_type == "block_ip":
        logger.info("[SOAR] BLOCK IP %s at %s for %s min", params.get("target"), params.get("layer"), params.get("duration_mins"))
        result = {"blocked_ip": params.get("target"), "layer": params.get("layer"), "duration_mins": params.get("duration_mins")}

    elif action_type == "rate_limit":
        logger.info("[SOAR] RATE LIMIT %s Mbps on ports %s", params.get("threshold_mbps"), params.get("ports"))
        result = {"threshold_mbps": params.get("threshold_mbps"), "ports": params.get("ports")}

    elif action_type == "enable_scrubbing":
        logger.info("[SOAR] ENABLE SCRUBBING via %s", params.get("provider"))
        result = {"provider": params.get("provider"), "enabled": True}

    elif action_type == "isolate_endpoint":
        logger.info("[SOAR] ISOLATE ENDPOINT %s via %s", params.get("target"), params.get("method"))
        result = {"isolated_host": params.get("target"), "method": params.get("method")}

    elif action_type == "revoke_credential":
        logger.info("[SOAR] REVOKE CREDENTIAL for %s (scope: %s)", params.get("target"), params.get("scope"))
        result = {"revoked_user": params.get("target"), "scope": params.get("scope")}

    elif action_type == "snapshot_disk":
        logger.info("[SOAR] DISK SNAPSHOT of %s for %s", params.get("target"), params.get("reason"))
        result = {"snapshot_id": str(uuid.uuid4())[:8], "host": params.get("target")}

    elif action_type == "block_c2":
        logger.info("[SOAR] BLOCK C2 IP %s for %s min", params.get("target"), params.get("duration_mins"))
        result = {"blocked_c2": params.get("target"), "duration_mins": params.get("duration_mins")}

    elif action_type == "lock_account":
        logger.info("[SOAR] LOCK ACCOUNT %s: %s", params.get("target"), params.get("reason"))
        result = {"locked_user": params.get("target"), "reason": params.get("reason")}

    elif action_type == "enforce_mfa":
        logger.info("[SOAR] ENFORCE MFA for %s", params.get("target"))
        result = {"mfa_enforced_for": params.get("target")}

    elif action_type == "capture_traffic":
        logger.info("[SOAR] CAPTURE TRAFFIC from %s for %ss", params.get("target"), params.get("duration_secs"))
        result = {"capture_id": str(uuid.uuid4())[:8], "host": params.get("target")}

    elif action_type == "segment_network":
        logger.info("[SOAR] NETWORK SEGMENT %s→%s: %s", params.get("src_zone"), params.get("dst_zone"), params.get("action"))
        result = {"src_zone": params.get("src_zone"), "dst_zone": params.get("dst_zone"), "action": params.get("action")}

    elif action_type == "scan_host":
        logger.info("[SOAR] IOC SCAN on %s", params.get("target"))
        result = {"scan_id": str(uuid.uuid4())[:8], "host": params.get("target"), "type": params.get("type")}

    elif action_type == "alert_analyst":
        logger.info("[SOAR] ALERT → %s [%s]: %s", params.get("channel"), params.get("severity"), params.get("message"))
        result = {"channel": params.get("channel"), "delivered": True, "message": params.get("message")}

    elif action_type in ("create_incident", "create_ticket"):
        incident_id = f"INC-{str(uuid.uuid4())[:4].upper()}"
        logger.info("[SOAR] CREATE INCIDENT %s: %s", incident_id, params.get("title", params.get("priority", "N/A")))
        result = {"incident_id": incident_id, "title": params.get("title"), "auto_assign": params.get("auto_assign")}

    elif action_type == "log_event":
        logger.info("[SOAR] LOG EVENT → %s/%s", params.get("target"), params.get("index"))
        result = {"logged": True, "destination": f"{params.get('target')}/{params.get('index')}"}

    else:
        logger.warning("[SOAR] Unknown action type: %s", action_type)
        result = {"warning": f"Unknown action type: {action_type}"}

    elapsed_ms = round((time.monotonic() - start) * 1000, 2)
    return {
        "action":     action_type,
        "params":     params,
        "result":     result,
        "elapsed_ms": elapsed_ms,
        "status":     "SUCCESS",
        "timestamp":  datetime.now(timezone.utc).isoformat(),
    }


# ─── Public API ───────────────────────────────────────────────────────────────

def select_playbook(label: str, classification: str) -> dict[str, Any] | None:
    """Return the best-matching playbook for a threat label/classification."""
    label_lc = label.lower()
    for pb in PLAYBOOKS.values():
        for trigger in pb["triggers"]:
            if trigger.lower() in label_lc or label_lc in trigger.lower():
                return pb
    # Fall back to generic alert
    return PLAYBOOKS.get("PB-GENERIC-ALERT")


def run_playbook(
    playbook_id: str,
    context: dict[str, Any],
) -> dict[str, Any]:
    """
    Execute all actions in a named playbook against the given event context.

    context keys (all optional, used for token substitution):
      source_ip, dest_ip, source_host, dest_host, affected_user, threat_label
    """
    pb = PLAYBOOKS.get(playbook_id)
    if not pb:
        return {"error": f"Playbook '{playbook_id}' not found", "available": list(PLAYBOOKS.keys())}

    execution_id = str(uuid.uuid4())
    start_time   = datetime.now(timezone.utc)
    logger.info("[SOAR] Running playbook %s (exec=%s)", playbook_id, execution_id[:8])

    executed_actions = []
    for action in pb["actions"]:
        result = _execute_action(action, context)
        executed_actions.append(result)

    total_ms = sum(a["elapsed_ms"] for a in executed_actions)

    return {
        "execution_id":     execution_id,
        "playbook_id":      playbook_id,
        "playbook_name":    pb["name"],
        "started_at":       start_time.isoformat(),
        "completed_at":     datetime.now(timezone.utc).isoformat(),
        "total_elapsed_ms": round(total_ms, 2),
        "actions_count":    len(executed_actions),
        "actions":          executed_actions,
        "status":           "COMPLETED",
        "context":          context,
    }


def auto_respond(event: dict[str, Any], detection: dict[str, Any]) -> dict[str, Any]:
    """
    Auto-select and run the appropriate playbook for a detected threat.
    Called by the /api/detect endpoint when auto_respond=true.
    """
    label          = event.get("threat", {}).get("label", "BENIGN")
    classification = detection.get("classification", "BENIGN")

    if classification == "BENIGN":
        return {"status": "NO_ACTION", "reason": "Event classified as benign"}

    pb = select_playbook(label, classification)
    if not pb:
        return {"status": "NO_PLAYBOOK", "reason": f"No playbook matched label='{label}'"}

    context = {
        "source_ip":     event.get("source", {}).get("ip", "unknown"),
        "dest_ip":       event.get("destination", {}).get("ip", "unknown"),
        "source_host":   event.get("source", {}).get("ip", "unknown"),
        "dest_host":     event.get("destination", {}).get("ip", "unknown"),
        "affected_user": "analyst",
        "threat_label":  label,
    }

    return run_playbook(pb["id"], context)
