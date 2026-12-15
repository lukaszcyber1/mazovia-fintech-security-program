# Module 04: Cloud SIEM, Threat Detection & Incident Response

## 1. Executive Summary & Objective
This module demonstrates the end-to-end implementation of a cloud-native Security Information and Event Management (SIEM) and Extended Detection and Response (XDR) pipeline for **Mazovia FinTech**. Telemetry from a hardened Linux workload (`vm-ubuntu-01`) is ingested into **Microsoft Sentinel** via the **Azure Monitor Agent (AMA)**, analyzed using custom **Kusto Query Language (KQL)** detection rules mapped to **MITRE ATT&CK**, and triaged in accordance with **EU NIS2**, **DORA**, and **ISO/IEC 27001:2022** incident management standards.

---

## 2. Telemetry & Detection Architecture
* **Monitored Asset:** `vm-ubuntu-01` (Ubuntu 24.04 LTS, Azure Sweden Central)
* **Log Collection Pipeline:** `Syslog` (`auth` / `authpriv` facilities) $\rightarrow$ Azure Monitor Agent (AMA) $\rightarrow$ Data Collection Rule (DCR) $\rightarrow$ Log Analytics Workspace (`law-mazovia-sec-01`)
* **SIEM / XDR Engine:** Microsoft Sentinel integrated with Microsoft Defender XDR Unified Portal
* **FinOps Hygiene:** Target VM deallocated (`Stopped (deallocated)`) immediately after validation (`0.00 EUR/hr` ongoing compute cost).

### Custom Detection Rule (KQL)
* **Rule Name:** *Linux Privilege Escalation and Local Account Creation via Sudo*
* **Severity:** High
* **MITRE ATT&CK Mapping:**
  * **T1548.003** – Abuse Elevation Control Mechanism: Sudo and Sudo Caching (*Privilege Escalation*)
  * **T1136.001** – Create Account: Local Account (*Persistence*)
  * **T1003.008** – OS Credential Dumping: `/etc/passwd` and `/etc/shadow` (*Credential Access*)

```kql
Syslog
| where Facility in ("auth", "authpriv")
| where ProcessName == "sudo"
| where SyslogMessage has_any ("useradd", "usermod", "userdel", "/etc/shadow", "visudo", "chmod +s")
| extend Actor = extract(@"^\s*([^\s:]+)", 1, SyslogMessage)
| extend ExecutedCommand = extract(@"COMMAND=(.+)$", 1, SyslogMessage)
| project TimeGenerated, Computer, Actor, ExecutedCommand, SyslogMessage
```

---

## 3. Incident Response & Root Cause Analysis (RCA) Report

### Incident Metadata
| Field | Value |
| :--- | :--- |
| **Incident IDs** | `1` – `57` (Unified Defender / Sentinel Queue) |
| **Detection Timestamp** | `2026-12-11 12:02:51 UTC` |
| **Affected Host** | `vm-ubuntu-01` |
| **Initiating Account** | `azureuser` |
| **Final Status** | `Closed` |
| **Classification** | `Benign Positive — Security Testing` |

### Timeline & Attack Simulation Reconstruction
1. **12:02 UTC – Initial Execution:** Controlled adversary simulation executed over SSH on `vm-ubuntu-01` using `sudo` to access `/etc/shadow` and provision a temporary local account (`svc_backup_temp`), followed by immediate account removal (`userdel`).
2. **12:05 UTC – Telemetry Ingestion:** AMA forwarded `authpriv` Syslog records to `law-mazovia-sec-01` (`Syslog` table, 57 total records verified).
3. **12:43 UTC – Alert Generation & Entity Mapping:** Scheduled analytics rule triggered high-severity incidents, correlating host entity `vm-ubuntu-01` and account entity `azureuser` on the Incident Attack Graph.
4. **SOC Triage & Closure:** Verified command provenance against authorized security testing window, documented findings in closing notes, and closed all incidents as *Benign Positive — Security Testing*.

### Root Cause Analysis: Alert Flood & SOC Tuning
* **Observation:** The rule generated **57 separate incidents** for a single test sequence.
* **Root Cause:** Misalignment between the query scheduling interval (`5 minutes`) and the lookback window (`5 hours`), combined with per-event alert grouping. Every 5 minutes, the engine re-evaluated historical events within the 5-hour window and spawned duplicate incidents.
* **Remediation & Tuning Actions:**
  1. Disabled the lab rule post-exercise to prevent background noise.
  2. Defined production tuning baseline: set **Lookback period = `5m`** (matching **Query frequency = `5m`**) and enabled **Event Grouping** (group all events into a single alert) to eliminate *Alert Fatigue*.

---

## 4. Regulatory & Governance Alignment (NIS2 / DORA / ISO 27001)

| Framework / Standard | Control / Article | Compliance Implementation |
| :--- | :--- | :--- |
| **EU NIS2 Directive** | **Art. 21(2)(b)** – Incident Handling | Structured triage workflow, entity correlation, and documented root cause analysis in SIEM. |
| **EU NIS2 Directive** | **Art. 23** – CSIRT Reporting Timelines | Evaluated against 24h Early Warning and 72h Incident Notification thresholds; classified as **Non-Reportable** (controlled internal security exercise with zero service impact). |
| **EU DORA** | **Art. 17–19** – ICT Incident Management | Standardized incident classification (*Benign Positive*), audit trail retention in Log Analytics, and post-incident tuning. |
| **ISO/IEC 27001:2022** | **A.5.24–A.5.28, A.8.15, A.8.16** | Centralized immutable Syslog forwarding outside the monitored host and automated anomalous privilege monitoring. |

---

## 5. Verification Evidence
* *(Upload your screenshots of the Incident Attack Graph showing `azureuser` $\leftrightarrow$ `vm-ubuntu-01` and the closed incident queue into an `assets/` subfolder and link them here).*
