"""
Dataset Preprocessor for the AI-Driven Cyber Resilience Platform.

Supported datasets:
  1. CyberFedDefender     — 23-feature DDoS/BruteForce/Ransomware dataset
  2. SmartSys-CTI         — IoT/IIoT DoS, spoofing, data-injection logs
  3. NetworkTrafficAnomaly— Packet-level features (size, IAT, protocol)
  4. AI-Enhanced Events   — High-level Kaggle cybersecurity event log

All datasets are normalized into the platform's Unified Event Schema (UES)
and output to data/processed/ as NDJSON files ready for Elasticsearch ingestion
or direct use by the anomaly detection engine.

Usage:
    python -m src.ingestion.dataset_preprocessor --dataset cyberfed --input path/to/raw.csv
    python -m src.ingestion.dataset_preprocessor --generate-synthetic --count 500
"""

import argparse
import json
import logging
import os
import random
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

# ─────────────────────────────────────────────────────────────────────────────
# Unified Event Schema (UES) — canonical output format
# ─────────────────────────────────────────────────────────────────────────────

def build_ues_event(
    event_id: str,
    timestamp: str,
    source_ip: str,
    dest_ip: str,
    source_port: int,
    dest_port: int,
    protocol: str,
    event_type: str,
    severity: str,               # CRITICAL / HIGH / MEDIUM / LOW / INFO
    label: str,                  # BENIGN or attack class
    mitre_tactic: str,
    mitre_technique: str,
    mitre_technique_id: str,
    features: dict[str, Any],
    raw_source: str,
    dataset_origin: str,
) -> dict[str, Any]:
    """Return a validated Unified Event Schema record."""
    return {
        "@timestamp": timestamp,
        "event": {
            "id": event_id,
            "type": event_type,
            "severity": severity,
            "dataset": dataset_origin,
        },
        "source": {"ip": source_ip, "port": source_port},
        "destination": {"ip": dest_ip, "port": dest_port},
        "network": {"protocol": protocol},
        "threat": {
            "label": label,
            "is_attack": label.upper() != "BENIGN",
            "mitre": {
                "tactic": mitre_tactic,
                "technique": mitre_technique,
                "technique_id": mitre_technique_id,
            },
        },
        "ml": {
            "features": features,
            "anomaly_score": None,   # filled later by anomaly_detector.py
        },
        "raw": raw_source,
    }


# ─────────────────────────────────────────────────────────────────────────────
# MITRE ATT&CK Mapping Table
# ─────────────────────────────────────────────────────────────────────────────

MITRE_MAP: dict[str, tuple[str, str, str]] = {
    # label (lowercase key) → (tactic, technique_name, technique_id)
    "ddos":               ("Impact",            "Network Denial of Service",         "T1498"),
    "dos":                ("Impact",            "Endpoint Denial of Service",         "T1499"),
    "bruteforce":         ("Credential Access", "Brute Force",                        "T1110"),
    "brute force":        ("Credential Access", "Brute Force",                        "T1110"),
    "ransomware":         ("Impact",            "Data Encrypted for Impact",          "T1486"),
    "spoofing":           ("Defense Evasion",   "Masquerading",                       "T1036"),
    "data injection":     ("Collection",        "Data from Information Repositories", "T1213"),
    "lateral movement":   ("Lateral Movement",  "Remote Services",                    "T1021"),
    "reconnaissance":     ("Reconnaissance",    "Active Scanning",                    "T1595"),
    "exfiltration":       ("Exfiltration",      "Exfiltration Over C2 Channel",       "T1041"),
    "port scan":          ("Reconnaissance",    "Network Service Discovery",          "T1046"),
    "web attack":         ("Initial Access",    "Exploit Public-Facing Application",  "T1190"),
    "valid accounts":     ("Initial Access",    "Valid Accounts",                     "T1078"),
    "benign":             ("N/A",               "N/A",                                "N/A"),
}


def map_mitre(label: str) -> tuple[str, str, str]:
    """Return (tactic, technique_name, technique_id) for a given label."""
    key = label.strip().lower()
    # Fuzzy match — try partial key lookup
    for k, v in MITRE_MAP.items():
        if k in key or key in k:
            return v
    return ("Unknown", "Unknown Technique", "T0000")


def severity_from_label(label: str) -> str:
    """Map attack class to severity string."""
    label_lc = label.lower()
    if any(x in label_lc for x in ["ransomware", "ddos"]):
        return "CRITICAL"
    if any(x in label_lc for x in ["bruteforce", "brute force", "dos", "lateral"]):
        return "HIGH"
    if any(x in label_lc for x in ["spoofing", "injection", "web attack"]):
        return "MEDIUM"
    if "benign" in label_lc:
        return "INFO"
    return "LOW"


# ─────────────────────────────────────────────────────────────────────────────
# Dataset Adapters
# ─────────────────────────────────────────────────────────────────────────────

class CyberFedDefenderAdapter:
    """
    Adapter for the CyberFedDefender dataset.

    Expected columns (subset of 23):
        src_ip, dst_ip, src_port, dst_port, protocol,
        pkt_size_mean, pkt_size_std, flow_duration, flow_bytes_per_sec,
        flow_pkts_per_sec, iat_mean, iat_std, tcp_flags, fwd_pkts,
        bwd_pkts, fwd_bytes, bwd_bytes, label, timestamp
    """

    FEATURE_COLS = [
        "pkt_size_mean", "pkt_size_std", "flow_duration", "flow_bytes_per_sec",
        "flow_pkts_per_sec", "iat_mean", "iat_std", "tcp_flags",
        "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes",
    ]

    def process(self, df: pd.DataFrame) -> list[dict]:
        records = []
        for _, row in df.iterrows():
            label = str(row.get("label", "BENIGN"))
            tactic, technique, tid = map_mitre(label)
            features = {col: float(row.get(col, 0)) for col in self.FEATURE_COLS if col in df.columns}
            ts = str(row.get("timestamp", datetime.now(timezone.utc).isoformat()))

            records.append(build_ues_event(
                event_id=str(uuid.uuid4()),
                timestamp=ts,
                source_ip=str(row.get("src_ip", "0.0.0.0")),
                dest_ip=str(row.get("dst_ip", "0.0.0.0")),
                source_port=int(row.get("src_port", 0)),
                dest_port=int(row.get("dst_port", 0)),
                protocol=str(row.get("protocol", "TCP")),
                event_type="network_flow",
                severity=severity_from_label(label),
                label=label,
                mitre_tactic=tactic,
                mitre_technique=technique,
                mitre_technique_id=tid,
                features=features,
                raw_source=row.to_json(),
                dataset_origin="CyberFedDefender",
            ))
        return records


class SmartSysCTIAdapter:
    """
    Adapter for the SmartSys-CTI IoT/IIoT dataset.

    Expected columns:
        device_id, device_type, src_ip, dst_ip, port,
        pkt_count, byte_count, duration_ms, inter_arrival_ms,
        signal_strength, anomaly_flag, attack_type, timestamp
    """

    FEATURE_COLS = [
        "pkt_count", "byte_count", "duration_ms", "inter_arrival_ms", "signal_strength",
    ]

    def process(self, df: pd.DataFrame) -> list[dict]:
        records = []
        for _, row in df.iterrows():
            attack = str(row.get("attack_type", "BENIGN"))
            label = "BENIGN" if str(row.get("anomaly_flag", "0")) == "0" else attack
            tactic, technique, tid = map_mitre(label)

            features = {col: float(row.get(col, 0)) for col in self.FEATURE_COLS if col in df.columns}
            features["device_type_encoded"] = hash(str(row.get("device_type", ""))) % 100

            records.append(build_ues_event(
                event_id=str(uuid.uuid4()),
                timestamp=str(row.get("timestamp", datetime.now(timezone.utc).isoformat())),
                source_ip=str(row.get("src_ip", "0.0.0.0")),
                dest_ip=str(row.get("dst_ip", "0.0.0.0")),
                source_port=int(row.get("port", 0)),
                dest_port=int(row.get("port", 0)),
                protocol="UDP",
                event_type="iot_telemetry",
                severity=severity_from_label(label),
                label=label,
                mitre_tactic=tactic,
                mitre_technique=technique,
                mitre_technique_id=tid,
                features=features,
                raw_source=row.to_json(),
                dataset_origin="SmartSys-CTI",
            ))
        return records


class NetworkTrafficAnomalyAdapter:
    """
    Adapter for the Network Traffic Anomaly Detection dataset.

    Expected columns:
        src_ip, dst_ip, src_port, dst_port, protocol,
        pkt_size, inter_arrival_time, ttl, tcp_window,
        fwd_pkts_per_sec, bwd_pkts_per_sec, label, timestamp
    """

    FEATURE_COLS = [
        "pkt_size", "inter_arrival_time", "ttl", "tcp_window",
        "fwd_pkts_per_sec", "bwd_pkts_per_sec",
    ]

    def process(self, df: pd.DataFrame) -> list[dict]:
        records = []
        for _, row in df.iterrows():
            label = str(row.get("label", "BENIGN"))
            tactic, technique, tid = map_mitre(label)
            features = {col: float(row.get(col, 0)) for col in self.FEATURE_COLS if col in df.columns}

            records.append(build_ues_event(
                event_id=str(uuid.uuid4()),
                timestamp=str(row.get("timestamp", datetime.now(timezone.utc).isoformat())),
                source_ip=str(row.get("src_ip", "0.0.0.0")),
                dest_ip=str(row.get("dst_ip", "0.0.0.0")),
                source_port=int(row.get("src_port", 0)),
                dest_port=int(row.get("dst_port", 0)),
                protocol=str(row.get("protocol", "TCP")),
                event_type="network_packet",
                severity=severity_from_label(label),
                label=label,
                mitre_tactic=tactic,
                mitre_technique=technique,
                mitre_technique_id=tid,
                features=features,
                raw_source=row.to_json(),
                dataset_origin="NetworkTrafficAnomaly",
            ))
        return records


class AIEnhancedEventsAdapter:
    """
    Adapter for the AI-Enhanced Cybersecurity Events (Kaggle) dataset.

    Expected columns:
        timestamp, event_type, source_ip, destination_ip,
        user, action, result, severity, category
    """

    def process(self, df: pd.DataFrame) -> list[dict]:
        records = []
        for _, row in df.iterrows():
            category = str(row.get("category", "BENIGN"))
            label = "BENIGN" if str(row.get("result", "")).lower() == "success" else category
            tactic, technique, tid = map_mitre(label)

            features = {
                "action_encoded": hash(str(row.get("action", ""))) % 100,
                "user_encoded":   hash(str(row.get("user",   ""))) % 1000,
                "result_encoded": 1 if str(row.get("result", "")).lower() == "failure" else 0,
            }

            records.append(build_ues_event(
                event_id=str(uuid.uuid4()),
                timestamp=str(row.get("timestamp", datetime.now(timezone.utc).isoformat())),
                source_ip=str(row.get("source_ip", "0.0.0.0")),
                dest_ip=str(row.get("destination_ip", "0.0.0.0")),
                source_port=0,
                dest_port=0,
                protocol="N/A",
                event_type=str(row.get("event_type", "security_event")),
                severity=str(row.get("severity", severity_from_label(label))).upper(),
                label=label,
                mitre_tactic=tactic,
                mitre_technique=technique,
                mitre_technique_id=tid,
                features=features,
                raw_source=row.to_json(),
                dataset_origin="AIEnhancedEvents",
            ))
        return records


# ─────────────────────────────────────────────────────────────────────────────
# Synthetic Data Generator
# Generates realistic data that mirrors all four dataset formats combined,
# suitable for immediate use without downloading external datasets.
# ─────────────────────────────────────────────────────────────────────────────

class SyntheticDataGenerator:
    """
    Generates synthetic events that mirror all four recommended datasets.
    Produces a realistic mix of benign baseline traffic and attack vectors
    aligned with MITRE ATT&CK, suitable for training the Isolation Forest model.
    """

    ATTACK_PROFILES = {
        "BENIGN": {
            "weight": 0.60,
            "pkt_size_mean": (400, 200),    # (mean, std)
            "flow_duration": (1.5, 0.8),
            "iat_mean":       (0.05, 0.02),
            "flow_bytes_per_sec": (50000, 20000),
        },
        "DDoS": {
            "weight": 0.10,
            "pkt_size_mean": (60, 10),
            "flow_duration": (0.1, 0.05),
            "iat_mean":       (0.001, 0.0005),
            "flow_bytes_per_sec": (5000000, 1000000),
        },
        "DoS": {
            "weight": 0.08,
            "pkt_size_mean": (80, 20),
            "flow_duration": (0.2, 0.1),
            "iat_mean":       (0.002, 0.001),
            "flow_bytes_per_sec": (3000000, 500000),
        },
        "Brute Force": {
            "weight": 0.07,
            "pkt_size_mean": (200, 50),
            "flow_duration": (0.5, 0.2),
            "iat_mean":       (0.1, 0.05),
            "flow_bytes_per_sec": (10000, 5000),
        },
        "Ransomware": {
            "weight": 0.04,
            "pkt_size_mean": (1400, 100),
            "flow_duration": (30.0, 10.0),
            "iat_mean":       (0.01, 0.005),
            "flow_bytes_per_sec": (100000, 50000),
        },
        "Spoofing": {
            "weight": 0.05,
            "pkt_size_mean": (150, 30),
            "flow_duration": (0.8, 0.3),
            "iat_mean":       (0.03, 0.01),
            "flow_bytes_per_sec": (20000, 8000),
        },
        "Data Injection": {
            "weight": 0.03,
            "pkt_size_mean": (900, 200),
            "flow_duration": (5.0, 2.0),
            "iat_mean":       (0.02, 0.01),
            "flow_bytes_per_sec": (80000, 30000),
        },
        "Lateral Movement": {
            "weight": 0.03,
            "pkt_size_mean": (300, 80),
            "flow_duration": (2.0, 1.0),
            "iat_mean":       (0.5, 0.2),
            "flow_bytes_per_sec": (15000, 5000),
        },
    }

    OT_IPS    = [f"10.100.{i}.{j}" for i in range(1, 5) for j in range(1, 10)]
    IT_IPS    = [f"192.168.{i}.{j}" for i in range(1, 10) for j in range(1, 20)]
    IOT_IPS   = [f"172.16.{i}.{j}" for i in range(1, 4) for j in range(1, 15)]
    EXT_IPS   = [f"{a}.{b}.{c}.{d}" for a, b, c, d in [
        (203, 0, 113, x) for x in range(1, 30)
    ]]
    PROTOCOLS = ["TCP", "UDP", "ICMP", "HTTP", "HTTPS", "MODBUS", "DNP3"]
    DEVICE_TYPES = ["PLC", "RTU", "HMI", "Sensor", "Gateway", "Workstation", "Server"]

    def __init__(self, seed: int = 42):
        random.seed(seed)
        np.random.seed(seed)

    def _sample_ip_pair(self, label: str) -> tuple[str, str]:
        """Return (src_ip, dst_ip) matching the attack scenario."""
        all_internal = self.OT_IPS + self.IT_IPS + self.IOT_IPS
        if label in ("DDoS", "DoS"):
            return random.choice(self.EXT_IPS), random.choice(all_internal)
        if label == "Lateral Movement":
            return random.choice(self.IT_IPS), random.choice(self.OT_IPS)
        if label == "BENIGN":
            src = random.choice(all_internal)
            dst = random.choice(all_internal + self.EXT_IPS)
            return src, dst
        return random.choice(self.EXT_IPS + self.IT_IPS), random.choice(all_internal)

    def _rand_port(self, label: str) -> tuple[int, int]:
        if label == "Brute Force":
            return random.randint(1024, 65535), random.choice([22, 3389, 445, 5900])
        if label in ("DDoS", "DoS"):
            return random.randint(1024, 65535), random.choice([80, 443, 53, 123])
        return random.randint(1024, 65535), random.choice([80, 443, 22, 25, 53, 502])

    def _build_features(self, profile: dict) -> dict:
        def sample(key: str) -> float:
            mu, sigma = profile[key]
            return max(0.0, float(np.random.normal(mu, sigma)))

        pkt_size_mean = sample("pkt_size_mean")
        flow_dur      = sample("flow_duration")
        iat           = sample("iat_mean")
        bps           = sample("flow_bytes_per_sec")

        fwd_pkts = max(1, int(np.random.normal(100, 40)))
        bwd_pkts = max(0, int(np.random.normal(80, 35)))

        return {
            "pkt_size_mean":       round(pkt_size_mean, 2),
            "pkt_size_std":        round(abs(np.random.normal(pkt_size_mean * 0.2, 10)), 2),
            "flow_duration":       round(flow_dur, 4),
            "flow_bytes_per_sec":  round(bps, 2),
            "flow_pkts_per_sec":   round(fwd_pkts / max(flow_dur, 0.001), 2),
            "iat_mean":            round(iat, 6),
            "iat_std":             round(abs(np.random.normal(iat * 0.3, 0.001)), 6),
            "tcp_flags":           random.randint(0, 255),
            "fwd_pkts":            fwd_pkts,
            "bwd_pkts":            bwd_pkts,
            "fwd_bytes":           int(fwd_pkts * pkt_size_mean),
            "bwd_bytes":           int(bwd_pkts * pkt_size_mean * 0.6),
            "ttl":                 random.choice([64, 128, 255]),
            "tcp_window":          random.choice([8192, 65535, 32768]),
            "signal_strength":     round(random.uniform(-90, -30), 1),
            "inter_arrival_ms":    round(iat * 1000, 3),
            "pkt_count":           fwd_pkts + bwd_pkts,
            "byte_count":          int((fwd_pkts + bwd_pkts) * pkt_size_mean),
            "duration_ms":         round(flow_dur * 1000, 2),
        }

    def generate(self, count: int = 500, start_time: datetime | None = None) -> list[dict]:
        """Generate `count` synthetic UES events."""
        if start_time is None:
            start_time = datetime.now(timezone.utc) - timedelta(hours=6)

        labels  = list(self.ATTACK_PROFILES.keys())
        weights = [self.ATTACK_PROFILES[l]["weight"] for l in labels]

        events = []
        current_time = start_time

        for _ in range(count):
            label   = random.choices(labels, weights=weights, k=1)[0]
            profile = self.ATTACK_PROFILES[label]
            src_ip, dst_ip = self._sample_ip_pair(label)
            src_port, dst_port = self._rand_port(label)
            tactic, technique, tid = map_mitre(label)
            features = self._build_features(profile)

            current_time += timedelta(seconds=random.uniform(0.5, 30))

            events.append(build_ues_event(
                event_id=str(uuid.uuid4()),
                timestamp=current_time.isoformat(),
                source_ip=src_ip,
                dest_ip=dst_ip,
                source_port=src_port,
                dest_port=dst_port,
                protocol=random.choice(self.PROTOCOLS),
                event_type=random.choice(["network_flow", "iot_telemetry", "auth_event"]),
                severity=severity_from_label(label),
                label=label,
                mitre_tactic=tactic,
                mitre_technique=technique,
                mitre_technique_id=tid,
                features=features,
                raw_source=json.dumps({"synthetic": True, "generator": "SyntheticDataGenerator"}),
                dataset_origin="Synthetic",
            ))

        logger.info(
            "Generated %d synthetic events. Attack breakdown: %s",
            count,
            {l: sum(1 for e in events if e["threat"]["label"] == l) for l in labels},
        )
        return events


# ─────────────────────────────────────────────────────────────────────────────
# Feature Extraction — produces the flat feature vector for ML training
# ─────────────────────────────────────────────────────────────────────────────

FEATURE_VECTOR_KEYS = [
    "pkt_size_mean", "pkt_size_std", "flow_duration", "flow_bytes_per_sec",
    "flow_pkts_per_sec", "iat_mean", "iat_std", "tcp_flags",
    "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes",
    "ttl", "tcp_window", "signal_strength", "inter_arrival_ms",
    "pkt_count", "byte_count", "duration_ms",
]


def extract_feature_vector(event: dict) -> list[float]:
    """
    Extract a flat numeric feature vector from a UES event.
    Missing features are filled with 0. Used by anomaly_detector.py.
    """
    feats = event.get("ml", {}).get("features", {})
    return [float(feats.get(k, 0.0)) for k in FEATURE_VECTOR_KEYS]


def events_to_dataframe(events: list[dict]) -> pd.DataFrame:
    """
    Convert a list of UES events to a pandas DataFrame
    with flat feature columns + metadata for ML training.
    """
    rows = []
    for e in events:
        row = {k: float(e["ml"]["features"].get(k, 0.0)) for k in FEATURE_VECTOR_KEYS}
        row["label"]           = e["threat"]["label"]
        row["is_attack"]       = int(e["threat"]["is_attack"])
        row["severity"]        = e["event"]["severity"]
        row["source_ip"]       = e["source"]["ip"]
        row["dest_ip"]         = e["destination"]["ip"]
        row["protocol"]        = e["network"]["protocol"]
        row["event_type"]      = e["event"]["type"]
        row["mitre_tactic"]    = e["threat"]["mitre"]["tactic"]
        row["mitre_technique"] = e["threat"]["mitre"]["technique"]
        row["mitre_id"]        = e["threat"]["mitre"]["technique_id"]
        row["timestamp"]       = e["@timestamp"]
        rows.append(row)
    return pd.DataFrame(rows)


# ─────────────────────────────────────────────────────────────────────────────
# I/O Helpers
# ─────────────────────────────────────────────────────────────────────────────

ADAPTER_MAP = {
    "cyberfed":  CyberFedDefenderAdapter,
    "smartsys":  SmartSysCTIAdapter,
    "nettraffic": NetworkTrafficAnomalyAdapter,
    "aienhanced": AIEnhancedEventsAdapter,
}


def load_and_process(dataset: str, input_path: str) -> list[dict]:
    """Load a raw CSV file and convert it to UES events."""
    if dataset not in ADAPTER_MAP:
        raise ValueError(f"Unknown dataset '{dataset}'. Choose from: {list(ADAPTER_MAP.keys())}")

    logger.info("Loading %s from %s …", dataset, input_path)
    df = pd.read_csv(input_path)
    logger.info("Loaded %d rows, %d columns", len(df), len(df.columns))

    adapter = ADAPTER_MAP[dataset]()
    events = adapter.process(df)
    logger.info("Produced %d UES events", len(events))
    return events


def save_ndjson(events: list[dict], output_path: str) -> None:
    """Save UES events as NDJSON (one JSON object per line)."""
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")
    logger.info("Saved %d events → %s", len(events), output_path)


def save_csv(events: list[dict], output_path: str) -> None:
    """Save UES events as a flat CSV for ML training."""
    df = events_to_dataframe(events)
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(output_path, index=False)
    logger.info("Saved ML-ready CSV (%d rows × %d cols) → %s", len(df), len(df.columns), output_path)


# ─────────────────────────────────────────────────────────────────────────────
# CLI Entry Point
# ─────────────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Preprocess cyber datasets into the platform's Unified Event Schema"
    )
    parser.add_argument(
        "--dataset", choices=list(ADAPTER_MAP.keys()),
        help="Dataset type to process",
    )
    parser.add_argument(
        "--input", type=str,
        help="Path to raw CSV input file",
    )
    parser.add_argument(
        "--generate-synthetic", action="store_true",
        help="Generate synthetic dataset instead of processing a real one",
    )
    parser.add_argument(
        "--count", type=int, default=500,
        help="Number of synthetic events to generate (default: 500)",
    )
    parser.add_argument(
        "--output-dir", type=str, default="data/processed",
        help="Directory to write processed output (default: data/processed)",
    )
    parser.add_argument(
        "--format", choices=["ndjson", "csv", "both"], default="both",
        help="Output format (default: both)",
    )
    args = parser.parse_args()

    if args.generate_synthetic:
        gen = SyntheticDataGenerator()
        events = gen.generate(count=args.count)
        stem = "synthetic_events"
    elif args.dataset and args.input:
        events = load_and_process(args.dataset, args.input)
        stem = f"{args.dataset}_processed"
    else:
        parser.error("Provide --generate-synthetic OR both --dataset and --input")
        return

    if args.format in ("ndjson", "both"):
        save_ndjson(events, os.path.join(args.output_dir, f"{stem}.ndjson"))
    if args.format in ("csv", "both"):
        save_csv(events, os.path.join(args.output_dir, f"{stem}.csv"))

    logger.info("Done. %d events processed.", len(events))


if __name__ == "__main__":
    main()
