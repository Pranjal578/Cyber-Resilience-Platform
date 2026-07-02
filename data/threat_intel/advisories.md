# CERT-In & MITRE ATT&CK — Cyber Threat Intelligence Advisories
# Used as local RAG context for the AI Assistant.
# Source: synthesised from CERT-In advisories, MITRE ATT&CK v14, NVD CVE database.

---

## CERT-In Advisory CIAD-2024-0031 — Critical Infrastructure Ransomware Campaign
**Date:** 2024-09-14
**Severity:** CRITICAL
**Affected Sectors:** Healthcare, Power, Education, Transport

A coordinated ransomware campaign using LockBit 3.0 and BlackCat/ALPHV variants has been observed targeting Indian government and critical national infrastructure entities. Attackers gain initial access via phishing emails containing macro-enabled documents, exploit unpatched CVE-2024-21887 (Ivanti Connect Secure), and then deploy lateral movement tools to traverse IT-OT boundaries.

**Indicators of Compromise (IoCs):**
- C2 domains: `update-secure[.]ru`, `cdn-msupdate[.]com`
- Dropper hash: `b3d4f...a9c2` (SHA256)
- TTP sequence: T1566 → T1078 → T1486 → T1490

**Recommended Actions:**
1. Patch CVE-2024-21887 on all Ivanti Connect Secure appliances immediately.
2. Enforce MFA on all remote access accounts.
3. Segment OT networks from IT networks using zone-based firewalls.
4. Deploy behavioural anomaly detection on SCADA historian servers.
5. Conduct immediate tabletop exercise simulating ransomware lateral movement.

---

## CERT-In Advisory CIAD-2024-0019 — DDoS Amplification Targeting Government Portals
**Date:** 2024-06-22
**Severity:** HIGH
**Affected Sectors:** Government Digital Services, National Informatics Centre (NIC)

Distributed Denial-of-Service attacks leveraging DNS amplification (CVE-2023-50387 — DNSSEC KeyTrap) and NTP reflection have been targeting Indian government web portals. Attackers are using compromised IoT devices as reflectors.

**TTP Mapping:**
- T1498.001 — Network DoS: Direct Network Flood
- T1498.002 — Network DoS: Reflection Amplification
- T1595.001 — Active Scanning: Scanning IP Blocks

**Recommended Actions:**
1. Enable rate limiting on DNS resolvers (< 50 responses/sec/IP).
2. Block NTP monlist responses on perimeter firewalls.
3. Subscribe to upstream DDoS scrubbing services.
4. Deploy anycast routing for critical government portal IPs.

---

## CERT-In Advisory CIAD-2023-0047 — Advanced Persistent Threat — APT41 / Winnti
**Date:** 2023-11-08
**Severity:** CRITICAL
**Affected Sectors:** Telecom, Defence, Research Institutions

Chinese state-sponsored threat actor APT41 has been observed conducting espionage campaigns against Indian telecom and defence research organisations. The campaign uses custom implants (KEYPLUG, DUSTPAN) and living-off-the-land techniques to persist undetected for months.

**Attack Progression:**
1. Initial Access via T1190 (Exploit Public-Facing Application) — targeting unpatched Citrix ADC (CVE-2023-4966)
2. Execution via T1059.001 (PowerShell)
3. Persistence via T1547.001 (Registry Run Keys)
4. Credential Dumping via T1003.001 (LSASS Memory)
5. Lateral Movement via T1021.002 (SMB/Windows Admin Shares)
6. Exfiltration via T1041 (Exfiltration Over C2 Channel) — encrypted HTTPS to Azure blob storage

**Recommended Actions:**
1. Patch Citrix ADC CVE-2023-4966 immediately (CVSS 9.4).
2. Enable PowerShell ScriptBlockLogging and forward to SIEM.
3. Deploy EDR with behavioural telemetry on all domain controllers.
4. Implement privileged access workstations (PAWs) for admin tasks.
5. Monitor for unusual LSASS memory access patterns.

---

## MITRE ATT&CK TTP Reference — OT/ICS Threat Tactics

### T1498 — Network Denial of Service
**Tactic:** Impact
**Platforms:** Windows, Linux, Network
**Description:** Adversaries may perform Network DoS attacks to degrade or block the availability of targeted resources. This can be achieved through volumetric flooding, protocol exploitation, or amplification.
**Mitigations:** M1037 (Filter Network Traffic), M1035 (Limit Access to Resource over Network)
**Observed in:** AIIMS Delhi attack (2022), CBSE infrastructure (2024-2026)

### T1110 — Brute Force
**Tactic:** Credential Access
**Sub-techniques:** T1110.001 (Password Guessing), T1110.003 (Password Spraying)
**Description:** Adversaries try many passwords against a single account or few passwords against many accounts to gain valid credentials.
**Mitigations:** M1036 (Account Use Policies — lockout), M1032 (Multi-Factor Authentication)

### T1486 — Data Encrypted for Impact (Ransomware)
**Tactic:** Impact
**Description:** Adversaries may encrypt data on target systems or on large numbers of systems in a network to interrupt availability of system and network resources.
**Detection:** Monitor for file modifications in bulk, new encryption processes, ransom note creation.
**Mitigations:** M1040 (Behavior Prevention on Endpoint), M1053 (Data Backup)

### T1021 — Remote Services (Lateral Movement)
**Tactic:** Lateral Movement
**Sub-techniques:** T1021.001 (RDP), T1021.002 (SMB), T1021.004 (SSH)
**Description:** Adversaries use Valid Accounts to log into a service that accepts remote connections (e.g. RDP, SMB, SSH) to move laterally through an IT-OT environment.
**OT Risk:** Particularly dangerous when used to pivot from IT zone to SCADA historian or HMI station.

### T1036 — Masquerading (IoT Spoofing)
**Tactic:** Defense Evasion
**Description:** Adversaries manipulate features of their artifacts to make them appear legitimate or benign to users and/or security tools. In IoT, devices may spoof legitimate sensor IDs.

### T1041 — Exfiltration Over C2 Channel
**Tactic:** Exfiltration
**Description:** Adversaries may steal data by exfiltrating it over an existing command and control channel. Data is encoded/encrypted with the same protocol as C2 communications.

### T1046 — Network Service Discovery
**Tactic:** Reconnaissance
**Description:** Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure, including TCP and UDP.

### T1213 — Data from Information Repositories (OT Protocol Injection)
**Tactic:** Collection
**Description:** In OT environments, adversaries may inject malicious commands into industrial protocols (Modbus, DNP3, OPC-UA) to manipulate PLC and RTU operations.
**Real-world example:** Ukraine power grid attack (2015) used injected SCADA commands.

---

## CVE Intelligence — High-Risk Vulnerabilities in CNI Context

### CVE-2024-21887 — Ivanti Connect Secure RCE (CVSS 9.1)
**Vendor:** Ivanti | **Product:** Connect Secure VPN
**Type:** Remote Code Execution
**Status:** Actively exploited in the wild (KEV catalogue)
**Patch:** Ivanti Security Advisory SA-2024-01-10
**Risk in CNI:** Used as initial access vector in ransomware campaigns targeting Indian healthcare and education sectors.

### CVE-2023-4966 — Citrix Bleed (CVSS 9.4)
**Vendor:** Citrix | **Product:** NetScaler ADC and NetScaler Gateway
**Type:** Sensitive Information Disclosure / Session Hijacking
**Status:** Actively exploited — allows session token theft without credentials
**Patch:** Citrix Security Bulletin CTX584986
**Risk in CNI:** Exploited by APT41 targeting defence research organisations.

### CVE-2023-50387 — DNSSEC KeyTrap (CVSS 7.5)
**Vendor:** Multiple DNS vendors (BIND, Unbound, PowerDNS)
**Type:** CPU exhaustion via crafted DNSSEC responses
**Status:** Patched — requires DNS server update
**Risk in CNI:** Used in DDoS amplification targeting government portals.

### CVE-2022-30190 — Follina (CVSS 7.8)
**Vendor:** Microsoft | **Product:** Office / MSDT
**Type:** Remote Code Execution via malicious Office documents
**Status:** Patched via MS22-05-014
**Risk in CNI:** Used in phishing campaigns targeting CERT-In-monitored entities.

### CVE-2021-44228 — Log4Shell (CVSS 10.0)
**Vendor:** Apache | **Product:** Log4j 2.x
**Type:** Remote Code Execution via JNDI injection
**Status:** Still unpatched on 40%+ of government Java-based services per CERT-In reports
**Risk in CNI:** Extremely high — trivially exploitable, persistent threat vector for APTs.

---

## Recommended Security Controls for Indian CNI

1. **Zero Trust Architecture**: Never trust, always verify. Apply to both IT and OT environments.
2. **Network Micro-segmentation**: Isolate IT (`192.168.x.x`) from OT (`10.100.x.x`) with unidirectional gateways.
3. **MFA Everywhere**: Enforce multi-factor authentication on all administrative access.
4. **Patch Management**: Prioritise KEV (Known Exploited Vulnerabilities) catalogue — patch within 14 days.
5. **Behavioural Anomaly Detection**: Deploy UEBA on SCADA historian, domain controllers, and VPN gateways.
6. **SOAR Playbooks**: Automate initial containment — reduce MTTD from weeks to minutes.
7. **Backup and Recovery**: Air-gapped, immutable backups tested monthly for ransomware resilience.
8. **Threat Intelligence Sharing**: Participate in CERT-In's ISAC (Information Sharing and Analysis Centre) for sector-specific threat intelligence.
