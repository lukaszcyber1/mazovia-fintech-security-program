# Enterprise Risk Register — Cloud Security Posture (Azure)

**Środowisko:** `Azure subscription 1` (Scope: Subscription)
**Standard bazowy:** Microsoft Cloud Security Benchmark (MCSB / ASC Default)
**Data audytu:** 2026-12-06
**Wynik bazowy:** 180 / 216 kontroli zgodnych (39 niezgodnych)
**Ograniczenie budżetowe (FinOps):** 0.00 EUR / mies. (aktywny wyłącznie plan Foundational CSPM)

| ID Ryzyka | Kontrola MCSB | Kategoria | Opis luki bezpieczeństwa | Poziom ryzyka | Decyzja (Treatment) | Uzasadnienie / Plan działania (FinOps 0 €) |
| :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| **RSK-001** | **PA-1 / PA-4** | Privileged Access | Pojedynczy właściciel subskrypcji oraz brak cyklicznego przeglądu uprawnień uprzywilejowanych. | **Wysokie** | **Mitigate** | Dodanie konta awaryjnego (Break-Glass) lub drugiego współwłaściciela oraz wymuszenie MFA w Entra ID (koszt: 0 €). |
| **RSK-002** | **NS-1 / NS-3** | Network Security | Brak pełnej segmentacji sieciowej oraz brak dedykowanego firewalla brzegowego (Azure Firewall). | **Wysokie** | **Mitigate / Transfer** | Zastąpienie płatnego Azure Firewall regułami Network Security Groups (NSG) na poziomie podsieci (koszt: 0 €). |
| **RSK-003** | **IR-2 / IR-3 / IR-5** | Incident Response | Brak skonfigurowanych powiadomień e-mail o incydentach bezpieczeństwa oraz brak automatycznej korelacji alertów. | **Średnie** | **Mitigate** | Uzupełnienie kontaktu bezpieczeństwa w sekcji *Powiadomienia e-mail* Defendera dla roli Owner (koszt: 0 €). |
| **RSK-004** | **LT-1 / LT-2** | Logging & Threat Detection | Wyłączone zaawansowane wykrywanie zagrożeń dla zasobów obliczeniowych oraz tożsamości. | **Średnie** | **Accept (FinOps)** | Wymaga płatnych planów Defender CWPP/Entra ID P2. Ryzyko zaakceptowane w ramach polityki zerowych kosztów. |
| **RSK-005** | **DP-2 / PV-4 / PV-6** | Data Protection & Vulnerability Mgmt | Brak automatycznego skanowania podatności oraz monitorowania anomalii na zasobach danych. | **Średnie** | **Accept (FinOps)** | Wymaga płatnego planu Defender CSPM / Servers (15 USD/mies.). W środowisku lab ryzyko jest akceptowane. |
