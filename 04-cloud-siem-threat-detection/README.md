[🇬🇧 English Version](#module-04-cloud-siem-threat-detection--incident-response) | [🇵🇱 Wersja Polska](#moduł-04-cloud-siem-wykrywanie-zagrożeń-i-reagowanie-na-incydenty-incident-response)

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

<img width="1920" height="1013" alt="03-closed-incidents-queue" src="https://github.com/user-attachments/assets/8a93edc6-956d-411c-a506-a95cbc525920" />
<img width="1870" height="990" alt="02-incident-attack-graph" src="https://github.com/user-attachments/assets/1c060f75-e9c1-4979-9c7e-4f06c6744002" />
<img width="1920" height="988" alt="01-kql-detection-rule" src="https://github.com/user-attachments/assets/fa7d1552-5912-4fd5-b9c6-fa8070004505" />

* Verified via Microsoft Defender XDR Incident Attack Graph (entity correlation: `azureuser` ↔ `vm-ubuntu-01`) and closed incident queue audit trail.




# Moduł 04: Cloud SIEM, Wykrywanie Zagrożeń i Reagowanie na Incydenty (Incident Response)

## 1. Podsumowanie wykonawcze i cel projektu
Moduł demonstruje wdrożenie kompletnego, chmurowego potoku monitorowania bezpieczeństwa (SIEM/XDR) dla organizacji **Mazovia FinTech**. Telemetria z zahardowanego serwera Linux (`vm-ubuntu-01`) jest przesyłana do usługi **Microsoft Sentinel** za pośrednictwem agenta **Azure Monitor Agent (AMA)**, analizowana za pomocą autorskich reguł detekcji **KQL** zmapowanych na macierz **MITRE ATT&CK**, a następnie obsługiwana zgodnie z wymogami dyrektywy **UE NIS2**, rozporządzenia **DORA** oraz normy **ISO/IEC 27001:2022**.

---

## 2. Architektura telemetrii i detekcji
* **Monitorowany zasób:** `vm-ubuntu-01` (Ubuntu 24.04 LTS, region Azure Sweden Central)
* **Potok zbierania logów:** `Syslog` (kategorie `auth` / `authpriv`) → Azure Monitor Agent (AMA) → Data Collection Rule (DCR) → Log Analytics Workspace (`law-mazovia-sec-01`)
* **Silnik SIEM / XDR:** Microsoft Sentinel zintegrowany z ujednoliconym portalem Microsoft Defender XDR
* **Higiena kosztowa (FinOps):** Maszyna wirtualna zatrzymana z cofnięciem przydziału (`Stopped (deallocated)`) natychmiast po zakończeniu testów (`0,00 EUR/h` kosztów mocy obliczeniowej).

### Autorska reguła detekcji (KQL)
* **Nazwa reguły:** *Linux Privilege Escalation and Local Account Creation via Sudo*
* **Poziom ważności (Severity):** Wysoki (*High*)
* **Mapowanie MITRE ATT&CK:**
  * **T1548.003** – Abuse Elevation Control Mechanism: Sudo and Sudo Caching (*Eskalacja uprawnień*)
  * **T1136.001** – Create Account: Local Account (*Utrwalenie dostępu / Persistence*)
  * **T1003.008** – OS Credential Dumping: `/etc/passwd` and `/etc/shadow` (*Pozyskiwanie poświadczeń*)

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

## 3. Raport z obsługi incydentu i analiza przyczyn źródłowych (RCA)

### Metadane incydentu
| Parametr | Wartość |
| :--- | :--- |
| **Identyfikatory zgłoszeń** | `1` – `57` (Kolejka Microsoft Defender / Sentinel) |
| **Czas wykrycia zdarzenia** | `2026-12-11 12:02:51 UTC` |
| **Monitorowany host** | `vm-ubuntu-01` |
| **Konto inicjujące** | `azureuser` |
| **Status końcowy** | `Closed` (Zamknięty) |
| **Klasyfikacja** | `Benign Positive — Security Testing` (Łagodny pozytywny — testowanie bezpieczeństwa) |

### Oś czasu i rekonstrukcja symulacji ataku
1. **12:02 UTC – Wykonanie symulacji:** Przeprowadzono kontrolowaną symulację nadużycia uprawnień przez SSH na hoście `vm-ubuntu-01` z użyciem `sudo` (odczyt pliku `/etc/shadow` oraz utworzenie tymczasowego konta lokalnego `svc_backup_temp`, a następnie jego usunięcie poleceniem `userdel`).
2. **12:05 UTC – Ingestia logów:** Agent AMA przekazał zdarzenia `authpriv` z usługi Syslog do obszaru roboczego `law-mazovia-sec-01` (tabela `Syslog`, zweryfikowano 57 rekordów).
3. **12:43 UTC – Generowanie alertów i korelacja encji:** Zaplanowana reguła analityczna wygenerowała alerty o wysokim priorytecie, łącząc na wykresie incydentu (*Incident Attack Graph*) encję hosta `vm-ubuntu-01` oraz konta `azureuser`.
4. **Triage SOC i zamknięcie:** Potwierdzono pochodzenie komend w ramach autoryzowanych testów bezpieczeństwa, udokumentowano wynik analizy w notatce zamknięcia (*Closing notes*) i zamknięto wszystkie zgłoszenia.

### Analiza przyczyn źródłowych (RCA): Zalew duplikatów alertów i tuning SOC
* **Obserwacja:** Reguła wygenerowała **57 oddzielnych incydentów** dla pojedynczej sekwencji testowej.
* **Przyczyna źródłowa:** Rozbieżność między częstotliwością uruchamiania zapytania (`5 minut`) a oknem przeszukiwania logów wstecz (`5 godzin`), połączona z generowaniem osobnego alertu dla każdego zdarzenia. Co 5 minut silnik ponownie analizował te same zdarzenia historyczne z ostatnich 5 godzin i tworzył zduplikowane zgłoszenia.
* **Działania naprawcze i tuning:**
  1. Wyłączono regułę laboratoryjną po zakończeniu ćwiczenia, aby wyeliminować zbędny szum w kolejce.
  2. Zdefiniowano standard konfiguracyjny dla środowiska produkcyjnego: wyrównanie okna przeszukiwania (**Lookback period = `5m`**) do harmonogramu uruchamiania (**Query frequency = `5m`**) oraz włączenie grupowania zdarzeń w jeden alert (*Event Grouping*) w celu eliminacji zjawiska *Alert Fatigue*.

---

## 4. Zgodność regulacyjna i Governance (NIS2 / DORA / ISO 27001)

| Regulacja / Norma | Wymaganie / Artykuł | Realizacja techniczna i procesowa |
| :--- | :--- | :--- |
| **Dyrektywa UE NIS2** | **Art. 21 ust. 2 lit. b** – Obsługa incydentów | Ustrukturyzowany proces analizy (triage), korelacja encji oraz udokumentowana analiza przyczyn źródłowych (RCA) w systemie SIEM. |
| **Dyrektywa UE NIS2** | **Art. 23** – Obowiązki sprawozdawcze do CSIRT | Ocena zdarzenia pod kątem progów raportowania (24h wczesne ostrzeżenie, 72h zgłoszenie incydentu); zakwalifikowano jako **niepodlegające zgłoszeniu** (kontrolowany test wewnętrzny bez wpływu na ciągłość usług). |
| **Rozporządzenie DORA** | **Art. 17–19** – Zarządzanie incydentami ICT | Standaryzowana klasyfikacja incydentów (*Benign Positive*), zachowanie ścieżki audytowej w Log Analytics oraz tuning reguł po incydencie. |
| **ISO/IEC 27001:2022** | **A.5.24–A.5.28, A.8.15, A.8.16** | Centralne gromadzenie logów poza monitorowanym serwerem oraz zautomatyzowane monitorowanie uprzywilejowanych operacji. |

---

## 5. Dowody weryfikacji
* Działanie detekcji oraz obsługi zgłoszeń potwierdzono za pomocą wykresu powiązań **Incident Attack Graph** w Microsoft Defender XDR (korelacja encji `azureuser` ↔ `vm-ubuntu-01`) oraz ścieżki audytowej zamkniętej kolejki incydentów w Microsoft Sentinel.

<img width="1920" height="1013" alt="03-closed-incidents-queue" src="https://github.com/user-attachments/assets/8a93edc6-956d-411c-a506-a95cbc525920" />
<img width="1870" height="990" alt="02-incident-attack-graph" src="https://github.com/user-attachments/assets/1c060f75-e9c1-4979-9c7e-4f06c6744002" />
<img width="1920" height="988" alt="01-kql-detection-rule" src="https://github.com/user-attachments/assets/fa7d1552-5912-4fd5-b9c6-fa8070004505" />
