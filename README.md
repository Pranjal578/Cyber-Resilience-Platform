# AI-Driven Cyber Resilience Platform for Critical National Infrastructure

An autonomous anomaly detection, attack-path correlation, vulnerability prioritisation, and incident response orchestration (SOAR) platform designed to protect Critical National Infrastructure (CNI).

Built with **Next.js 16 (React 19 + Three.js WebGL)** and a **Flask API (scikit-learn + RAG)**.

---

## 🛡️ Problem Context

Critical National Infrastructure (CNI) operates on heterogeneous IT, OT, and IoT environments. Attackers leverage "low-and-slow" Advanced Persistent Threats (APTs) to infiltrate networks weeks or months before executing impact tactics (e.g. LockBit ransomware or DDoS).

Traditional signature-based detection fails because threats are often customized or zero-day. This platform acts as a **behavioural intelligence layer** that establishes baseline device profiles, maps multi-stage attacks to the MITRE ATT&CK framework, prioritises vulnerabilities using live network exposure, and automates edge containment (SOAR) within seconds.

---

## 🌐 System Architecture

```mermaid
graph TD
    A[Heterogeneous Logs: IT/OT/IoT] -->|Ingestion & UES Normalisation| B(Dataset Preprocessor)
    B -->|Numeric Feature Vectors| C(Isolation Forest Anomaly Detector)
    B -->|Network & Alert Topology| D(Attack Graph Correlation Engine)
    C -->|Anomaly Score & Classification| E[Flask REST API]
    D -->|D3-Compatible JSON Graph| E
    E -->|API Streaming / SSE| F[Next.js 16 Frontend WebGL]
    E -->|Playbook Automation| G(SOAR Orchestrator)
    H[(Local Advisories md)] -->|Keyword Retrieval RAG| I(AI Chat Assistant)
    E -->|RAG Prompts / Gemini & OpenAI| I
```

### 1. Ingestion & Preprocessing

* Normalises multi-source datasets (CyberFedDefender, SmartSys-CTI, NetworkTrafficAnomaly) into our **Unified Event Schema (UES)** ([dataset_preprocessor.py](file:///d:/Program%20Files/code/projects/cyber-resilience-platform/src/ingestion/dataset_preprocessor.py)).

### 2. Behavioral Anomaly Engine

* Utilises scikit-learn's `IsolationForest` to analyze 19 statistical network features (packet sizes, inter-arrival times, flow durations) ([anomaly_detector.py](file:///d:/Program%20Files/code/projects/cyber-resilience-platform/src/analytics/anomaly_detector.py)).
* Returns normalized anomaly scores in `[0, 1]`, categorising traffic from `BENIGN` to `CRITICAL` at machine speed.

### 3. Attack Graph Engine & 3D WebGL Visualization

* Correlates network connections and alerts into lateral movement chains ([graph_engine.py](file:///d:/Program%20Files/code/projects/cyber-resilience-platform/src/analytics/graph_engine.py)).
* Renders a force-directed 3D topology canvas using `@react-three/fiber` ([AttackGraph.tsx](file:///d:/Program%20Files/code/projects/cyber-resilience-platform/frontend/components/three/AttackGraph.tsx)), highlighting compromised subnets, active attack vectors, and edge traffic paths.

### 4. Vulnerability Prioritisation Engine

* Matches asset inventories against live CVE threat profiles ([vulnerabilities.py](file:///d:/Program%20Files/code/projects/cyber-resilience-platform/api/routes/vulnerabilities.py)).
* Dynamically ranks patching queues using asset criticality and live subnet compromise status:
    $$\text{Priority Score} = \text{CVSS} \times \text{Zone Mult} \times \text{Criticality Mult} \times \text{KEV Bonus} \times \text{Compromise Status}$$

### 5. Autonomous Response Orchestrator (SOAR)

* Executes containment playbooks ([orchestrator.py](file:///d:/Program%20Files/code/projects/cyber-resilience-platform/api/controllers/orchestrator.py)) when critical threats are confirmed:

* `PB-DDOS-RESPONSE`: Edge firewall IP blocking and rate-limiting.
* `PB-RANSOMWARE-CONTAIN`: Network quarantine of host, VM disk snapshots, credential revoking.

### 6. RAG-Augmented SOC Assistant

* Augments a chat assistant ([assistant.py](file:///d:/Program%20Files/code/projects/cyber-resilience-platform/api/routes/assistant.py)) using a keyword retrieval search over local CERT-In CNI cyberattack advisories and MITRE ATT&CK reference markdown guides.
* Calls Gemini, OpenAI, or local Ollama endpoints to synthesize dynamic mitigation steps.

---

## 🚀 Getting Started

### Prerequisites

* Python >= 3.10
* Node.js >= 18
* An API key for Google Gemini or OpenAI (optional, defaults to offline templates)

### 📂 Setup Environment Configuration

Clone the template to configure your variables:

```bash
cp .env.example .env
```

Provide your API keys to enable live AI assistant generation:

```bash
GEMINI_API_KEY=AIzaSy...
# or
OPENAI_API_KEY=sk-...
```

---

## 🛠️ Run Locally

### 1. Run the Flask API

Create a virtual environment and install the backend requirements:

```bash
# Create and activate virtual environment
python -m venv .venv
.venv\Scripts\activate      # Windows
source .venv/bin/activate    # Linux/macOS

# Install dependencies
pip install -r requirements.txt

# Start Flask server
flask --app api.app run --debug
```

The API is served at `http://localhost:5000`.

### 2. Run the Next.js Frontend

Install NPM packages and run the development hot-reloading server:

```bash
cd frontend
npm install
npm run dev
```

Open [http://localhost:3000](http://localhost:3000) in your browser. All `/api/*` rewrites are proxied to Flask automatically.

---

## 🐳 Docker Deployment

To run the full stack containerised (Next.js + Flask API + local servers):

```bash
docker compose up --build
```

The frontend dashboard is served at `http://localhost:3000`.
