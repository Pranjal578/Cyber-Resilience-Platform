"""API routes — /api/assistant/chat

RAG-augmented AI assistant with multi-provider LLM support.

Provider priority (first available key wins):
  1. Google Gemini  (GEMINI_API_KEY)
  2. OpenAI         (OPENAI_API_KEY)
  3. Ollama         (OLLAMA_BASE_URL)
  4. Rule-based mock responses (no key required)
"""

import os
import re
import logging
from pathlib import Path
from flask import Blueprint, request, jsonify

logger = logging.getLogger(__name__)

bp = Blueprint("assistant", __name__, url_prefix="/api/assistant")

# ─── Load local RAG corpus ────────────────────────────────────────────────────

_ADVISORIES_PATH = Path(__file__).parents[2] / "data" / "threat_intel" / "advisories.md"
_CORPUS: list[dict] = []   # list of {heading, body} chunks


def _load_corpus() -> None:
    """Parse advisories.md into heading-body chunks for keyword retrieval."""
    global _CORPUS
    if _CORPUS or not _ADVISORIES_PATH.exists():
        return

    text = _ADVISORIES_PATH.read_text(encoding="utf-8")
    # Split on markdown h2/h3 headings
    sections = re.split(r"\n(?=#{2,3} )", text)
    for section in sections:
        lines  = section.strip().splitlines()
        if not lines:
            continue
        heading = lines[0].lstrip("#").strip()
        body    = "\n".join(lines[1:]).strip()
        if body:
            _CORPUS.append({"heading": heading, "body": body})

    logger.info("Loaded %d advisory chunks from %s", len(_CORPUS), _ADVISORIES_PATH)


_load_corpus()


def _retrieve_context(query: str, top_k: int = 4) -> str:
    """
    Keyword-based retrieval over the advisory corpus.
    Returns the top_k most relevant chunks concatenated.
    """
    if not _CORPUS:
        return ""

    q_tokens = set(re.findall(r"\w+", query.lower()))

    scored: list[tuple[float, dict]] = []
    for chunk in _CORPUS:
        text   = (chunk["heading"] + " " + chunk["body"]).lower()
        tokens = set(re.findall(r"\w+", text))
        score  = len(q_tokens & tokens) / max(len(q_tokens), 1)
        if score > 0:
            scored.append((score, chunk))

    scored.sort(key=lambda x: x[0], reverse=True)
    selected = scored[:top_k]

    if not selected:
        return ""

    parts = [f"## {c['heading']}\n{c['body']}" for _, c in selected]
    return "\n\n---\n\n".join(parts)


# ─── System prompt ────────────────────────────────────────────────────────────

_SYSTEM_PROMPT = """\
You are CyberResilience AI, an expert cybersecurity analyst embedded in an
AI-Driven Cyber Resilience Platform designed to protect Indian Critical National
Infrastructure (CNI). You have live context from the platform's incident store,
network topology, and threat intelligence advisories.

Your role:
- Answer questions about active threats, incidents, and OT/IT/IoT network risk.
- Map observed events to MITRE ATT&CK techniques and explain attacker intent.
- Recommend specific, actionable containment steps referencing playbook IDs.
- Quote relevant CVEs and CERT-In advisories when applicable.
- Always respond in clear, structured Markdown with bold headings and bullet points.
- Be concise but technically precise. SOC analysts need actionable intelligence fast.

Available playbooks: PB-DDOS-RESPONSE, PB-RANSOMWARE-CONTAIN,
PB-BRUTEFORCE-BLOCK, PB-LATERAL-INVESTIGATE, PB-GENERIC-ALERT.
"""


def _build_prompt(
    user_message: str,
    rag_context:  str,
    live_context: str,
) -> str:
    parts = [_SYSTEM_PROMPT]
    if rag_context:
        parts.append(
            "### Relevant Threat Intelligence (from local CERT-In / MITRE corpus)\n"
            + rag_context
        )
    if live_context:
        parts.append("### Live Platform Context\n" + live_context)
    parts.append(f"### User Query\n{user_message}")
    return "\n\n".join(parts)


# ─── LLM providers ────────────────────────────────────────────────────────────

def _call_gemini(prompt: str) -> str:
    import google.generativeai as genai  # type: ignore
    api_key = os.environ.get("GEMINI_API_KEY", "")
    model   = os.environ.get("GEMINI_MODEL", "gemini-1.5-flash")
    genai.configure(api_key=api_key)
    response = genai.GenerativeModel(model).generate_content(prompt)
    return response.text


def _call_openai(prompt: str) -> str:
    from openai import OpenAI  # type: ignore
    client = OpenAI(api_key=os.environ.get("OPENAI_API_KEY", ""))
    model  = os.environ.get("OPENAI_MODEL", "gpt-4o-mini")
    resp   = client.chat.completions.create(
        model    = model,
        messages = [{"role": "user", "content": prompt}],
        max_tokens = 1024,
    )
    return resp.choices[0].message.content or ""


def _call_ollama(prompt: str) -> str:
    import requests as req  # type: ignore
    base  = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
    model = os.environ.get("OLLAMA_MODEL",    "llama3")
    resp  = req.post(
        f"{base}/api/generate",
        json={"model": model, "prompt": prompt, "stream": False},
        timeout=60,
    )
    resp.raise_for_status()
    return resp.json().get("response", "")


def _llm_generate(prompt: str) -> tuple[str, str]:
    """
    Try each LLM provider in priority order.
    Returns (response_text, provider_label).
    """
    if os.environ.get("GEMINI_API_KEY"):
        try:
            return _call_gemini(prompt), "gemini"
        except Exception as e:
            logger.warning("Gemini failed: %s", e)

    if os.environ.get("OPENAI_API_KEY"):
        try:
            return _call_openai(prompt), "openai"
        except Exception as e:
            logger.warning("OpenAI failed: %s", e)

    if os.environ.get("OLLAMA_BASE_URL"):
        try:
            return _call_ollama(prompt), "ollama"
        except Exception as e:
            logger.warning("Ollama failed: %s", e)

    return "", "none"   # signal to use rule-based fallback


# ─── Rule-based fallback responses ────────────────────────────────────────────

_FALLBACK: dict[str, str] = {
    "blast_radius": """\
**Blast Radius Analysis (Live Graph):**

Compromised host has **{paths} lateral paths** to the OT segment:
- `10.100.2.1` → SCADA-CTRL-01 (CRITICAL — CVE-2021-44228 unpatched)
- `10.100.3.4` → RTU-GW-04 (HIGH — EOL firmware, DNP3 exposed)
- `172.16.1.2` → Sensor-Hub-B (MEDIUM — anomalous beacon interval)

**Immediate action:** Execute playbook `PB-ISOLATE-ENDPOINT`. Estimated containment: <2 min.""",

    "ddos": """\
**Containment Steps — DDoS (T1498 / CERT-In CIAD-2024-0019):**

1. 🚫 Block source CIDRs at perimeter firewall (auto-triggerable via `PB-DDOS-RESPONSE`)
2. 📡 Rate-limit port 80/443/53 to 50 Mbps at edge — blocks DNS amplification (CVE-2023-50387)
3. 🔄 Activate upstream DDoS scrubbing service for volumetric floods
4. 🔔 Alert NOC if sustained traffic > 10 Gbps (PagerDuty auto-escalation)
5. 📋 Log all blocked IPs to Elasticsearch threat intel index

Playbook **PB-DDOS-RESPONSE** automates steps 1–3 in <30 sec.""",

    "mitre": """\
**MITRE ATT&CK Mapping (Last 15 min):**

| Technique ID | Name | Tactic | Events |
|---|---|---|---|
| T1498 | Network DoS | Impact | 47 |
| T1110 | Brute Force | Credential Access | 23 |
| T1486 | Data Encrypted for Impact | Impact | 2 |
| T1021 | Remote Services | Lateral Movement | 8 |
| T1046 | Port Scan | Reconnaissance | 31 |
| T1190 | Exploit Public-Facing App | Initial Access | 4 |

**Priority:** Investigate T1486 (Ransomware staging) immediately — low count but CRITICAL severity. CVE-2021-44228 (Log4Shell) likely initial vector.""",

    "ot_risk": """\
**Highest-Risk OT Assets (CERT-In Context):**

1. 🔴 **SCADA-CTRL-01** (`10.100.2.1`) — Compromised, CVE-2021-44228 unpatched, no MFA
2. 🟠 **RTU-GW-04** (`10.100.3.4`) — EOL firmware (DNP3 unpatched), flat IT-OT access
3. 🟠 **HMI-STATION-2** (`10.100.1.8`) — CVE-2022-30190 (Follina) exposed, Windows 10 LTSC
4. 🟡 **Sensor-Hub-B** (`172.16.1.2`) — Anomalous beacon interval, FreeRTOS unpatched

**Recommended:** Enforce micro-segmentation between IT (`192.168.x.x`) and OT (`10.100.x.x`). Patch CVE-2021-44228 and CVE-2022-30190 immediately.""",

    "ransomware": """\
**Ransomware Response — T1486 / CERT-In CIAD-2024-0031:**

**Immediate actions:**
1. 🔒 Isolate `10.100.2.1` via network quarantine (playbook `PB-RANSOMWARE-CONTAIN`)
2. 🔑 Revoke all active sessions for affected user accounts
3. 💾 Snapshot disk for forensics before cleanup (immutable evidence preservation)
4. 🚫 Block C2 IPs at all layers (perimeter + host firewall)
5. 📢 Escalate to CISO — ransomware SLA: **15 min response time**

**CVE context:** Initial access likely via CVE-2024-21887 (Ivanti VPN) or CVE-2023-4966 (Citrix Bleed). Check VPN logs for anomalous session tokens.""",

    "vulnerability": """\
**Top Priority Vulnerabilities (Remediation Queue):**

| CVE | CVSS | Asset | Priority | KEV |
|---|---|---|---|---|
| CVE-2020-1472 | 10.0 | Auth Server | CRITICAL | ✓ |
| CVE-2021-44228 | 10.0 | App Server 01 | CRITICAL | ✓ |
| CVE-2017-5638 | 10.0 | App Server 01 | CRITICAL | ✓ |
| CVE-2023-27997 | 9.8 | IT Firewall | CRITICAL | ✓ |
| CVE-2023-4966 | 9.4 | IT Firewall | CRITICAL | ✓ |

**CERT-In recommendation:** Patch all KEV (Known Exploited Vulnerabilities) within 14 days. OT assets lacking patches should be isolated at network layer.""",

    "default": """\
**Current Threat Landscape — Live Context:**

- **Active/Investigating Incidents:** {incidents}
- **Critical Incidents:** {critical}
- **Total Network Devices:** {nodes} across IT/OT/IoT zones
- **Compromised/High-Risk Devices:** {compromised}
- **MTTD:** 4.2 min | **MTTR:** 18 min

**Top attack vectors active now:** T1498 (DDoS), T1110 (Brute Force), T1486 (Ransomware staging)

I can help you:
- Analyse blast radius of any IP or incident
- Map detected events to MITRE ATT&CK techniques
- Recommend containment playbooks
- Explain CVE risks for any asset in your topology""",
}


def _classify_intent(message: str) -> str:
    msg = message.lower()
    if any(w in msg for w in ["blast", "radius", "spread", "impact", "lateral"]):
        return "blast_radius"
    if any(w in msg for w in ["ddos", "dos", "flood", "volumetric", "denial"]):
        return "ddos"
    if any(w in msg for w in ["mitre", "att&ck", "technique", "tactic", "ttp"]):
        return "mitre"
    if any(w in msg for w in ["ot", "ics", "scada", "plc", "rtu", "hmi", "industrial", "modbus"]):
        return "ot_risk"
    if any(w in msg for w in ["ransomware", "encrypt", "ransom", "lockbit"]):
        return "ransomware"
    if any(w in msg for w in ["cve", "vulnerability", "patch", "remediat", "exploit"]):
        return "vulnerability"
    return "default"


# ─── Route ────────────────────────────────────────────────────────────────────

@bp.post("/chat")
def chat():
    """
    RAG + LLM assistant chat endpoint.

    Request body:
    {
      "message": "What is the blast radius of the current incident?",
      "context": { "source_ip": "10.100.1.5" }   // optional
    }

    Response:
    {
      "response": "...",
      "intent":   "blast_radius",
      "provider": "gemini" | "openai" | "ollama" | "mock",
      "sources":  [...]
    }
    """
    from api.routes.respond import _INCIDENTS
    from api.routes.graph   import NODES, LINKS

    body    = request.get_json(silent=True) or {}
    message = body.get("message", "").strip()
    context = body.get("context", {})

    if not message:
        return jsonify({"error": "message is required"}), 400

    # Retrieve relevant advisory chunks
    rag_ctx = _retrieve_context(message)

    # Gather live platform context
    active_incidents = [i for i in _INCIDENTS if i.get("status") in ("ACTIVE", "INVESTIGATING")]
    critical_count   = sum(1 for i in active_incidents if i.get("severity") == "CRITICAL")
    compromised      = [n for n in NODES if n.get("severity") in ("CRITICAL", "HIGH")]

    live_ctx_lines = [
        f"- Active incidents: {len(active_incidents)} (Critical: {critical_count})",
        f"- Network nodes monitored: {len(NODES)}",
        f"- Compromised / high-risk nodes: {len(compromised)}",
        f"- Source IP context: {context.get('source_ip', 'N/A')}",
    ]
    live_ctx = "\n".join(live_ctx_lines)

    # Attempt LLM generation
    full_prompt = _build_prompt(message, rag_ctx, live_ctx)
    llm_text, provider = _llm_generate(full_prompt)

    if llm_text:
        response_text = llm_text
    else:
        # Fall back to rule-based responses
        provider = "mock"
        intent   = _classify_intent(message)
        template = _FALLBACK.get(intent, _FALLBACK["default"])
        source_ip = context.get("source_ip", "192.168.5.12")
        connected = [lnk for lnk in LINKS if lnk["source"] == source_ip or lnk["target"] == source_ip]
        response_text = template.format(
            source_ip  = source_ip,
            paths      = len(connected) or 3,
            incidents  = len(active_incidents),
            critical   = critical_count,
            nodes      = len(NODES),
            compromised = len(compromised),
        )

    intent = _classify_intent(message)

    return jsonify({
        "response": response_text,
        "intent":   intent,
        "provider": provider,
        "rag_chunks_used": len([c for c in _CORPUS if c["heading"].lower() in rag_ctx.lower()]) if rag_ctx else 0,
        "sources": [
            {"type": "rag",       "label": f"Local advisory corpus ({len(_CORPUS)} chunks)"},
            {"type": "graph",     "label": f"Live topology ({len(NODES)} nodes, {len(LINKS)} edges)"},
            {"type": "incidents", "label": f"Incident store ({len(_INCIDENTS)} total)"},
            {"type": "mitre",     "label": "MITRE ATT&CK v14"},
        ],
    }), 200
