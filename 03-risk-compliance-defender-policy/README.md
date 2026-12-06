# Module 03: Risk & Compliance Posture Management

## Cel modułu
Ustanowienie ciągłego monitoringu zgodności (CSPM) dla subskrypcji Azure przy zachowaniu ścisłego rygoru kosztowego (**FinOps: 0.00 EUR**), identyfikacja luk względem standardu **Microsoft Cloud Security Benchmark (MCSB)** oraz udokumentowanie decyzji zarządczych w rejestrze ryzyka.

## Wdrożona architektura i kontrola kosztów (FinOps)
1. **Rejestracja dostawców zasobów:** Aktywowano `Microsoft.Security` oraz `Microsoft.PolicyInsights` w ramach subskrypcji.
2. **Konfiguracja Microsoft Defender for Cloud:**
   - Włączono wyłącznie darmowy plan **Foundational CSPM** (pokrycie: Pełne).
   - Wyłączono wszystkie płatne plany CWPP oraz Defender CSPM (miesięczny koszt: `0.00 EUR`).
3. **Audyt Azure Policy:** Zweryfikowano przypisanie domyślnej inicjatywy `ASC Default` (216 kontroli bezpieczeństwa).

## Wyniki oceny bazowej (Baseline Audit)
- **Kontrole zgodne:** `180 / 216` (83.3%)
- **Kontrole niezgodne:** `39 / 216` (16.7%)
- **Kluczowe obszary niezgodności:** Privileged Access (`PA-1`, `PA-4`), Network Security (`NS-1`, `NS-3`), Incident Response (`IR-2`, `IR-3`), Logging & Threat Detection (`LT-1`, `LT-2`).

![Azure Policy Compliance Baseline](./assets/mcsb-compliance-baseline.png)

## Artefakty w repozytorium
- [`risk-register.md`](./risk-register.md) — sformalizowany rejestr ryzyka wraz z klasyfikacją decyzji (*Mitigate* vs. *FinOps Risk Acceptance*).
