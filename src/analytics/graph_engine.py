"""
Attack Graph Engine — builds node/edge topology from UES events.

Usage:
    python -m src.analytics.graph_engine --generate-graph --count 200
"""

import argparse
import json
import logging
import random
import uuid
from collections import defaultdict
from typing import Any

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

# ─── Zone classification ──────────────────────────────────────────────────────

def _classify_zone(ip: str) -> str:
    """Classify IP address into network zone."""
    if ip.startswith("10.100."):       return "OT"
    if ip.startswith("192.168."):      return "IT"
    if ip.startswith("172.16."):       return "IoT"
    if ip.startswith("10."):           return "IT"
    return "EXTERNAL"

def _classify_node_type(zone: str, ip: str) -> str:
    """Infer node type from zone and IP pattern."""
    if zone == "EXTERNAL":             return "attacker"
    if zone == "OT":
        seg = ip.split(".")
        last = int(seg[-1]) if seg[-1].isdigit() else 1
        if last <= 2:                  return "plc"
        if last <= 4:                  return "rtu"
        if last <= 6:                  return "hmi"
        return "gateway"
    if zone == "IoT":                  return "sensor"
    # IT zone
    seg = ip.split(".")
    last = int(seg[-1]) if seg[-1].isdigit() else 1
    if last <= 5:                      return "server"
    if last <= 20:                     return "workstation"
    return "firewall"

_SEV_SCORE = {"CRITICAL": 0.95, "HIGH": 0.75, "MEDIUM": 0.50, "LOW": 0.20, "INFO": 0.05}


# ─── AttackGraphBuilder ───────────────────────────────────────────────────────

class AttackGraphBuilder:
    """
    Builds a JSON-serializable attack graph from a list of UES events.

    Node schema:
        { id, label, type, zone, ip, severity, risk_score, compromised, open_incidents }

    Edge schema:
        { id, source, target, tactic, technique_id, severity, type, active, animated, weight }
    """

    def __init__(self) -> None:
        self._nodes: dict[str, dict[str, Any]] = {}
        self._edges: list[dict[str, Any]]      = []

    def _get_or_create_node(self, ip: str, severity: str) -> str:
        """Return node ID, creating the node if it doesn't already exist."""
        if ip not in self._nodes:
            zone  = _classify_zone(ip)
            ntype = _classify_node_type(zone, ip)
            base_risk = _SEV_SCORE.get(severity, 0.3)
            self._nodes[ip] = {
                "id":             ip,
                "label":          ip,
                "type":           ntype,
                "zone":           zone,
                "ip":             ip,
                "severity":       severity,
                "risk_score":     round(base_risk + random.uniform(-0.05, 0.05), 2),
                "compromised":    severity in ("CRITICAL", "HIGH") and zone in ("IT", "OT"),
                "open_incidents": 0,
            }
        else:
            # Escalate severity if a worse event is seen for this node
            current = self._nodes[ip]["severity"]
            sev_order = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
            if sev_order.index(severity) > sev_order.index(current):
                self._nodes[ip]["severity"] = severity
                self._nodes[ip]["risk_score"] = round(
                    _SEV_SCORE.get(severity, 0.3) + random.uniform(-0.05, 0.05), 2
                )
                self._nodes[ip]["compromised"] = severity in ("CRITICAL", "HIGH") and \
                    self._nodes[ip]["zone"] in ("IT", "OT")
        return ip

    def _add_edge(
        self,
        source_ip: str,
        target_ip: str,
        tactic: str,
        technique_id: str,
        severity: str,
        label: str,
    ) -> None:
        """Add a directed edge between two nodes."""
        edge_type = (
            "attack"   if _classify_zone(source_ip) == "EXTERNAL" else
            "lateral"  if _classify_zone(source_ip) != _classify_zone(target_ip) else
            "flow"
        )
        self._edges.append({
            "id":           str(uuid.uuid4())[:8],
            "source":       source_ip,
            "target":       target_ip,
            "tactic":       tactic,
            "technique_id": technique_id,
            "severity":     severity,
            "label":        label,
            "type":         edge_type,
            "active":       edge_type in ("attack", "lateral"),
            "animated":     severity in ("CRITICAL", "HIGH"),
            "weight":       3 if severity == "CRITICAL" else 2 if severity == "HIGH" else 1,
        })

    def build_from_events(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        """
        Process UES events into a graph JSON suitable for the 3D visualizer.
        Returns { nodes: [...], edges: [...], summary: {...} }
        """
        self._nodes.clear()
        self._edges.clear()

        # Track incident counts per destination (target) node
        incident_count: dict[str, int] = defaultdict(int)

        for event in events:
            src_ip = event.get("source", {}).get("ip", "0.0.0.0")
            dst_ip = event.get("destination", {}).get("ip", "0.0.0.0")
            sev    = event.get("event", {}).get("severity", "INFO")
            label  = event.get("threat", {}).get("label", "UNKNOWN")
            tactic = event.get("threat", {}).get("mitre", {}).get("tactic", "Unknown")
            tid    = event.get("threat", {}).get("mitre", {}).get("technique_id", "T0000")

            if src_ip == "0.0.0.0" or dst_ip == "0.0.0.0":
                continue

            self._get_or_create_node(src_ip, "INFO" if sev == "INFO" else sev)
            self._get_or_create_node(dst_ip, sev)

            if event.get("threat", {}).get("is_attack", False):
                self._add_edge(src_ip, dst_ip, tactic, tid, sev, f"{label} ({tid})")
                incident_count[dst_ip] += 1

        # Apply incident counts to nodes
        for ip, count in incident_count.items():
            if ip in self._nodes:
                self._nodes[ip]["open_incidents"] = count

        nodes = list(self._nodes.values())
        edges = self._edges

        compromised = [n for n in nodes if n["compromised"]]
        return {
            "nodes": nodes,
            "edges": edges,
            "summary": {
                "total_nodes":       len(nodes),
                "total_edges":       len(edges),
                "compromised_count": len(compromised),
                "active_attacks":    sum(1 for e in edges if e["active"]),
                "lateral_moves":     sum(1 for e in edges if e["type"] == "lateral"),
                "zones": {
                    z: sum(1 for n in nodes if n["zone"] == z)
                    for z in ("IT", "OT", "IoT", "EXTERNAL")
                },
            },
        }


# ─── CLI ──────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build an attack graph from UES events"
    )
    parser.add_argument("--generate-graph", action="store_true",
                        help="Generate synthetic events and build a graph")
    parser.add_argument("--count", type=int, default=200,
                        help="Number of synthetic events (default: 200)")
    parser.add_argument("--output", type=str, default="data/processed/attack_graph.json",
                        help="Output JSON path")
    parser.add_argument("--input-ndjson", type=str, default="",
                        help="Path to processed NDJSON file to build graph from")
    args = parser.parse_args()

    if args.generate_graph:
        from src.ingestion.dataset_preprocessor import SyntheticDataGenerator

        logger.info("Generating %d synthetic events …", args.count)
        events = SyntheticDataGenerator().generate(count=args.count)

    elif args.input_ndjson:
        import os
        if not os.path.exists(args.input_ndjson):
            logger.error("File not found: %s", args.input_ndjson)
            return
        with open(args.input_ndjson, encoding="utf-8") as f:
            events = [json.loads(line) for line in f if line.strip()]
        logger.info("Loaded %d events from %s", len(events), args.input_ndjson)
    else:
        parser.print_help()
        return

    builder = AttackGraphBuilder()
    graph   = builder.build_from_events(events)

    from pathlib import Path
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(graph, f, indent=2)

    logger.info(
        "Graph saved → %s  [%d nodes, %d edges, %d compromised]",
        args.output,
        graph["summary"]["total_nodes"],
        graph["summary"]["total_edges"],
        graph["summary"]["compromised_count"],
    )


if __name__ == "__main__":
    main()
