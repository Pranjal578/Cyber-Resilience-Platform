"""
Vulnerability Prioritisation API — /api/vulnerabilities

Returns a risk-ranked list of CVEs mapped to the organisation's asset inventory.
Priority scores are computed by combining:
  - CVE base CVSS score
  - Asset zone multiplier (OT > IT > IoT > External)
  - Compromise status of the target node
  - Exploitability in-the-wild flag (KEV membership)
  - Network exposure (is the asset internet-reachable?)

In production this would query NVD/CISA KEV APIs and cross-reference
a live asset inventory from Neo4j or an asset management system.
"""

import random
from datetime import datetime, timezone
from flask import Blueprint, request, jsonify

bp = Blueprint("vulnerabilities", __name__, url_prefix="/api/vulnerabilities")

# ─── Asset inventory ─────────────────────────────────────────────────────────
# In production: query Neo4j / CMDB. Mirrors the graph nodes in graph.py.

ASSETS = [
    {"id": "ot-plc1",  "label": "SCADA-CTRL-01",  "ip": "10.100.2.1",    "zone": "OT",  "type": "plc",         "compromised": True,  "internet_facing": False, "os": "Windows Server 2012 R2", "criticality": "CRITICAL"},
    {"id": "ot-rtu",   "label": "RTU-GW-04",       "ip": "10.100.3.4",    "zone": "OT",  "type": "rtu",         "compromised": False, "internet_facing": False, "os": "Embedded Linux 2.6",    "criticality": "HIGH"},
    {"id": "ot-hmi",   "label": "HMI-STATION-2",   "ip": "10.100.1.8",    "zone": "OT",  "type": "hmi",         "compromised": False, "internet_facing": False, "os": "Windows 10 LTSC",       "criticality": "HIGH"},
    {"id": "ot-gw",    "label": "OT Gateway",       "ip": "10.100.0.1",    "zone": "OT",  "type": "gateway",     "compromised": True,  "internet_facing": False, "os": "Cisco IOS 15.x",        "criticality": "HIGH"},
    {"id": "it-srv1",  "label": "App Server 01",    "ip": "192.168.1.20",  "zone": "IT",  "type": "server",      "compromised": True,  "internet_facing": False, "os": "Ubuntu 20.04 LTS",      "criticality": "HIGH"},
    {"id": "it-srv2",  "label": "Auth Server",      "ip": "192.168.5.12",  "zone": "IT",  "type": "server",      "compromised": True,  "internet_facing": False, "os": "Windows Server 2019",   "criticality": "HIGH"},
    {"id": "it-fw",    "label": "IT Firewall",       "ip": "192.168.0.1",   "zone": "IT",  "type": "firewall",    "compromised": False, "internet_facing": True,  "os": "Fortinet FortiOS 7.x",  "criticality": "CRITICAL"},
    {"id": "dmz-lb",   "label": "Load Balancer",     "ip": "10.0.0.5",      "zone": "DMZ", "type": "network",     "compromised": False, "internet_facing": True,  "os": "NGINX / F5 BIG-IP",     "criticality": "HIGH"},
    {"id": "it-ws1",   "label": "Analyst WS",        "ip": "192.168.2.11",  "zone": "IT",  "type": "workstation", "compromised": False, "internet_facing": False, "os": "Windows 11",            "criticality": "MEDIUM"},
    {"id": "iot-hub",  "label": "Sensor-Hub-B",      "ip": "172.16.1.2",    "zone": "IoT", "type": "sensor",      "compromised": False, "internet_facing": False, "os": "FreeRTOS 10.x",         "criticality": "MEDIUM"},
]

# ─── CVE catalogue ────────────────────────────────────────────────────────────

CVES = [
    {
        "cve_id":      "CVE-2021-44228",
        "title":       "Log4Shell — Apache Log4j2 JNDI RCE",
        "cvss":        10.0,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "severity":    "CRITICAL",
        "in_kev":      True,
        "exploit_available": True,
        "affected_product": "Apache Log4j 2.x",
        "patch_available": True,
        "patch_ref":   "https://logging.apache.org/log4j/2.x/security.html",
        "description": "JNDI lookup injection in Log4j 2.x allows unauthenticated RCE via crafted log messages. Extremely widespread in Java-based government services.",
        "mitre_technique": "T1190",
        "applicable_asset_ids": ["it-srv1", "it-srv2", "dmz-lb"],
    },
    {
        "cve_id":      "CVE-2023-4966",
        "title":       "Citrix Bleed — NetScaler Session Token Leak",
        "cvss":        9.4,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "severity":    "CRITICAL",
        "in_kev":      True,
        "exploit_available": True,
        "affected_product": "Citrix NetScaler ADC / Gateway",
        "patch_available": True,
        "patch_ref":   "https://support.citrix.com/article/CTX584986",
        "description": "Unauthenticated session token disclosure allows hijacking of active admin sessions without credentials. Actively exploited by APT41.",
        "mitre_technique": "T1078",
        "applicable_asset_ids": ["it-fw", "dmz-lb"],
    },
    {
        "cve_id":      "CVE-2024-21887",
        "title":       "Ivanti Connect Secure — Command Injection RCE",
        "cvss":        9.1,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
        "severity":    "CRITICAL",
        "in_kev":      True,
        "exploit_available": True,
        "affected_product": "Ivanti Connect Secure VPN",
        "patch_available": True,
        "patch_ref":   "https://forums.ivanti.com/s/article/KB-CVE-2024-21887",
        "description": "Command injection in Ivanti Connect Secure allows authenticated admin to execute arbitrary commands. Used in ransomware initial access chains.",
        "mitre_technique": "T1190",
        "applicable_asset_ids": ["it-fw", "it-srv1"],
    },
    {
        "cve_id":      "CVE-2022-30190",
        "title":       "Follina — Microsoft MSDT Remote Code Execution",
        "cvss":        7.8,
        "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
        "severity":    "HIGH",
        "in_kev":      True,
        "exploit_available": True,
        "affected_product": "Microsoft Office / MSDT",
        "patch_available": True,
        "patch_ref":   "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-30190",
        "description": "Malicious Office documents invoke MSDT protocol handler to execute arbitrary code without macros enabled. Widely used in phishing campaigns.",
        "mitre_technique": "T1566",
        "applicable_asset_ids": ["it-ws1", "ot-hmi"],
    },
    {
        "cve_id":      "CVE-2023-50387",
        "title":       "DNSSEC KeyTrap — CPU Exhaustion via Crafted Responses",
        "cvss":        7.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "severity":    "HIGH",
        "in_kev":      False,
        "exploit_available": True,
        "affected_product": "BIND, Unbound, PowerDNS",
        "patch_available": True,
        "patch_ref":   "https://kb.isc.org/docs/cve-2023-50387",
        "description": "Crafted DNSSEC responses force recursive resolvers into excessive CPU consumption, causing DoS. Used in amplification DDoS against government portals.",
        "mitre_technique": "T1498",
        "applicable_asset_ids": ["it-srv1", "dmz-lb"],
    },
    {
        "cve_id":      "CVE-2023-27997",
        "title":       "FortiOS SSL-VPN Heap Overflow Pre-auth RCE",
        "cvss":        9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "severity":    "CRITICAL",
        "in_kev":      True,
        "exploit_available": True,
        "affected_product": "Fortinet FortiOS SSL-VPN",
        "patch_available": True,
        "patch_ref":   "https://www.fortiguard.com/psirt/FG-IR-23-097",
        "description": "Heap-based buffer overflow in FortiOS SSL-VPN module allows unauthenticated RCE. Affects the perimeter firewall which has direct OT zone access.",
        "mitre_technique": "T1190",
        "applicable_asset_ids": ["it-fw"],
    },
    {
        "cve_id":      "CVE-2022-26134",
        "title":       "Confluence Server OGNL Injection RCE",
        "cvss":        9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "severity":    "CRITICAL",
        "in_kev":      True,
        "exploit_available": True,
        "affected_product": "Atlassian Confluence Server",
        "patch_available": True,
        "patch_ref":   "https://confluence.atlassian.com/doc/confluence-security-advisory-2022-06-02",
        "description": "Unauthenticated OGNL injection in Confluence Server web work component. Multiple ransomware groups exploited this in initial access.",
        "mitre_technique": "T1190",
        "applicable_asset_ids": ["it-srv1", "it-srv2"],
    },
    {
        "cve_id":      "CVE-2019-10149",
        "title":       "Exim Remote Code Execution (The Return of the WIZard)",
        "cvss":        9.8,
        "cvss_vector": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "severity":    "CRITICAL",
        "in_kev":      False,
        "exploit_available": True,
        "affected_product": "Exim mail transfer agent",
        "patch_available": True,
        "patch_ref":   "https://www.exim.org/static/doc/security/CVE-2019-10149.txt",
        "description": "Improper validation of recipient address in Exim allows RCE as root. OT SCADA servers running EOL mail servers are particularly exposed.",
        "mitre_technique": "T1190",
        "applicable_asset_ids": ["ot-plc1", "ot-hmi"],
    },
    {
        "cve_id":      "CVE-2017-5638",
        "title":       "Apache Struts2 OGNL Injection RCE",
        "cvss":        10.0,
        "cvss_vector": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "severity":    "CRITICAL",
        "in_kev":      True,
        "exploit_available": True,
        "affected_product": "Apache Struts2",
        "patch_available": True,
        "patch_ref":   "https://struts.apache.org/announce-2017",
        "description": "Remote code execution via malicious Content-Type HTTP header. Many government legacy portals still run unpatched Struts2 (CERT-In report 2024).",
        "mitre_technique": "T1190",
        "applicable_asset_ids": ["it-srv1", "dmz-lb"],
    },
    {
        "cve_id":      "CVE-2020-1472",
        "title":       "Zerologon — Netlogon Privilege Escalation",
        "cvss":        10.0,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "severity":    "CRITICAL",
        "in_kev":      True,
        "exploit_available": True,
        "affected_product": "Windows Active Directory",
        "patch_available": True,
        "patch_ref":   "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2020-1472",
        "description": "Cryptographic flaw in Netlogon allows unauthenticated attacker to set computer password of domain controller to empty string, gaining full domain admin.",
        "mitre_technique": "T1003",
        "applicable_asset_ids": ["it-srv2", "ot-hmi"],
    },
]

# ─── Priority scoring ─────────────────────────────────────────────────────────

_ZONE_MULT   = {"OT": 1.35, "CRITICAL": 1.3, "IT": 1.0, "DMZ": 1.1, "IoT": 0.95, "EXTERNAL": 0.7}
_CRIT_MULT   = {"CRITICAL": 1.2, "HIGH": 1.05, "MEDIUM": 1.0, "LOW": 0.85}
_ASSET_MAP   = {a["id"]: a for a in ASSETS}


def _compute_priority(cve: dict, asset: dict) -> float:
    """
    Priority score = CVSS × zone_mult × criticality_mult × kev_bonus × compromise_bonus × exposure_bonus
    Capped at 100.0.
    """
    score = cve["cvss"] * 10.0   # base out of 100

    # Zone multiplier
    zone = asset.get("zone", "IT")
    score *= _ZONE_MULT.get(zone, 1.0)

    # Asset criticality
    crit = asset.get("criticality", "MEDIUM")
    score *= _CRIT_MULT.get(crit, 1.0)

    # Known Exploited Vulnerability bonus
    if cve.get("in_kev"):
        score *= 1.25

    # Already compromised node — immediate action
    if asset.get("compromised"):
        score *= 1.40

    # Internet-facing — higher exposure
    if asset.get("internet_facing"):
        score *= 1.15

    return round(min(score, 100.0), 1)


def _severity_label(score: float) -> str:
    if score >= 90: return "CRITICAL"
    if score >= 70: return "HIGH"
    if score >= 50: return "MEDIUM"
    return "LOW"


# ─── Routes ───────────────────────────────────────────────────────────────────

@bp.get("")
def list_vulnerabilities():
    """
    Return a prioritised list of CVE–asset pairings.

    Query params:
      zone     : filter by zone (IT | OT | IoT | DMZ | ALL)
      severity : filter by severity (CRITICAL | HIGH | MEDIUM | LOW | ALL)
      limit    : max results (default 50)
    """
    zone_filter = request.args.get("zone",     "ALL").upper()
    sev_filter  = request.args.get("severity", "ALL").upper()
    limit       = int(request.args.get("limit", 50))

    rows = []
    for cve in CVES:
        for asset_id in cve["applicable_asset_ids"]:
            asset = _ASSET_MAP.get(asset_id)
            if not asset:
                continue
            if zone_filter != "ALL" and asset["zone"].upper() != zone_filter:
                continue

            priority = _compute_priority(cve, asset)
            sev      = _severity_label(priority)

            if sev_filter != "ALL" and sev != sev_filter:
                continue

            rows.append({
                "id":              f"{cve['cve_id']}-{asset_id}",
                "cve_id":          cve["cve_id"],
                "title":           cve["title"],
                "cvss":            cve["cvss"],
                "cvss_vector":     cve["cvss_vector"],
                "cve_severity":    cve["severity"],
                "priority_score":  priority,
                "priority_label":  sev,
                "in_kev":          cve["in_kev"],
                "exploit_available": cve["exploit_available"],
                "patch_available": cve["patch_available"],
                "patch_ref":       cve["patch_ref"],
                "description":     cve["description"],
                "mitre_technique": cve["mitre_technique"],
                "affected_product": cve["affected_product"],
                "asset": {
                    "id":            asset["id"],
                    "label":         asset["label"],
                    "ip":            asset["ip"],
                    "zone":          asset["zone"],
                    "type":          asset["type"],
                    "compromised":   asset["compromised"],
                    "os":            asset["os"],
                    "criticality":   asset["criticality"],
                    "internet_facing": asset["internet_facing"],
                },
            })

    # Sort by priority descending
    rows.sort(key=lambda r: r["priority_score"], reverse=True)
    rows = rows[:limit]

    # Summary stats
    total    = len(rows)
    critical = sum(1 for r in rows if r["priority_label"] == "CRITICAL")
    high     = sum(1 for r in rows if r["priority_label"] == "HIGH")
    kev      = sum(1 for r in rows if r["in_kev"])
    compromised_assets = sum(1 for r in rows if r["asset"]["compromised"])

    return jsonify({
        "summary": {
            "total":              total,
            "critical":           critical,
            "high":               high,
            "kev_count":          kev,
            "compromised_assets": compromised_assets,
            "generated_at":       datetime.now(timezone.utc).isoformat(),
        },
        "vulnerabilities": rows,
    }), 200


@bp.get("/stats")
def vuln_stats():
    """Return aggregate vulnerability statistics for dashboard KPIs."""
    all_rows = []
    for cve in CVES:
        for asset_id in cve["applicable_asset_ids"]:
            asset = _ASSET_MAP.get(asset_id)
            if not asset:
                continue
            all_rows.append(_compute_priority(cve, asset))

    return jsonify({
        "total_findings":   len(all_rows),
        "critical":         sum(1 for s in all_rows if s >= 90),
        "high":             sum(1 for s in all_rows if 70 <= s < 90),
        "medium":           sum(1 for s in all_rows if 50 <= s < 70),
        "low":              sum(1 for s in all_rows if s < 50),
        "kev_count":        sum(1 for c in CVES if c["in_kev"]),
        "patch_available":  sum(1 for c in CVES if c["patch_available"]),
        "mean_cvss":        round(sum(c["cvss"] for c in CVES) / len(CVES), 2),
    }), 200
