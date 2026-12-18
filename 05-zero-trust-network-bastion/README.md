**🇬🇧 English** | [🇵🇱 Polski](README.pl.md)

---

# Module 05 — Zero Trust Networking & BCP (Azure)

This module reduces the external attack surface of **`vm-ubuntu-01`** in the **Mazovia FinTech** Azure environment using **Zero Trust** networking principles (network segmentation, subnet-level traffic filtering, and removal of direct internet exposure) and establishes a zone-redundant disk recovery point for **Business Continuity Planning (BCP)**.

These controls support the program's alignment with **EU NIS2**, **DORA**, and **ISO/IEC 27001:2022** security practices around network isolation, protected administrative access, and resilience.

## Scope of Implemented Changes

1. **Network Segmentation (`vnet-swedencentral-2`)**
   - Created an isolated subnet **`snet-data-isolated`** alongside **`snet-swedencentral-1`** (`172.16.0.0/24`).
   - Deployed Network Security Group **`nsg-data-isolated`** and associated it with `snet-data-isolated`.
   - Added an explicit inbound deny rule: **`Deny-All-Inbound-ZeroTrust`** (Priority: `4000`, Source: `Any`, Source port: `*`, Destination: `Any`, Destination port: `*`, Protocol: `Any`, Action: `Deny`).

2. **Workload Hardening (`vm-ubuntu-01`)**
   - Removed the inbound rule **`300 SSH`** (`TCP/22`, Source: `Any`, Action: `Allow`) from **`vmubuntu01nsg199`**.
   - Associated **`vmubuntu01nsg199`** at the subnet level (`snet-swedencentral-1`) in addition to the NIC (`vm-ubuntu-01841`) for layered filtering.
   - Disassociated and permanently deleted public IP **`vmubuntu01ip444`** (`4.223.132.206`). The VM now operates solely on private IP **`172.16.0.4`**, while **`vnet-swedencentral-2-bastion`** is deployed in the resource group for private administrative access without exposing SSH to the internet.

3. **BCP Recovery Point (OS Disk Snapshot)**
   - Created a full read-only snapshot **`snap-vm-ubuntu-01-bcp`** of OS disk **`vm-ubuntu-01_disk1_c7885155d5654c31a433b866a5fd78d5`** (`30 GiB`, `Sweden Central`, created `2026-12-17 19:21:50`).
   - Configuration: **Full** snapshot, **Standard HDD (Zone-Redundant Storage / ZRS)**, encryption with **Platform-managed key (PMK)**, state: **Available** (`100%`, `Succeeded`).

## Before vs. After Comparison

| Control | Before | After |
| --- | --- | --- |
| **Public IP (`vm-ubuntu-01`)** | `4.223.132.206` (`vmubuntu01ip444`) | Removed (resource deleted) |
| **Private IP** | `172.16.0.4` | `172.16.0.4` |
| **SSH Inbound Rule (`TCP/22`)** | `300 SSH` (`Any` → `Allow`) | Removed (3 default rules remaining) |
| **`vmubuntu01nsg199` Scope** | 0 subnets, 1 NIC | 1 subnet (`snet-swedencentral-1`), 1 NIC (`vm-ubuntu-01841`) |
| **Isolated Data Tier** | None | `snet-data-isolated` + `nsg-data-isolated` (`4000 Deny`) |
| **OS Disk BCP Snapshot** | None | `snap-vm-ubuntu-01-bcp` (`Full`, `30 GiB`, ZRS) |

## Resource Inventory (`RG-Cloud-Lab`)

*Resource group metadata location: `West Europe` (`17` succeeded deployments). All `11` deployed resources reside in **`Sweden Central`**:*

| Resource | Type | Role |
| --- | --- | --- |
| `vnet-swedencentral-2` | Virtual network | Core VNet hosting `snet-swedencentral-1` and `snet-data-isolated` |
| `vnet-swedencentral-2-bastion` | Bastion | Private administrative access without public VM IPs |
| `vm-ubuntu-01` | Virtual machine | Hardened Linux workload |
| `vm-ubuntu-01841` | Network interface | VM NIC (`172.16.0.4`, no public IP) |
| `vm-ubuntu-01_disk1_c7885155d5654c31a433b866a5fd78d5` | Disk | OS disk (`30 GiB`) |
| `vmubuntu01nsg199` | Network security group | Inbound/outbound filtering on `snet-swedencentral-1` and `vm-ubuntu-01841` |
| `nsg-data-isolated` | Network security group | Explicit inbound deny-all protection for `snet-data-isolated` |
| `snap-vm-ubuntu-01-bcp` | Snapshot | Full zone-redundant OS disk backup for BCP |
| `law-mazovia-sec-01` | Log Analytics workspace | Centralized log and telemetry storage |
| `dcr-ubuntu-syslog-01` | Data collection rule | Syslog ingestion pipeline from `vm-ubuntu-01` |
| `SecurityInsights(law-mazovia-sec-01)` | Solution | SIEM/security analytics layer |

## Verification Evidence

### 1. Before Hardening (Public IP & Open SSH Port 22)
![vm-ubuntu-01 networking before hardening](screenshots/05_01_vm_networking_before.png.png)

### 2. After Hardening (No Public IP, SSH Removed, Subnet + NIC NSG)
![vm-ubuntu-01 networking after hardening](screenshots/05_02_vm_networking_after.png.png)

### 3. BCP OS Disk Snapshot (`snap-vm-ubuntu-01-bcp`)
![snap-vm-ubuntu-01-bcp snapshot properties](screenshots/05_03_bcp_snapshot.png.png)

### 4. Resource Group Summary (`RG-Cloud-Lab` — 11/11 Resources)
![RG-Cloud-Lab resource summary](screenshots/05_04_rg_summary.png.png)

## Residual Risks & Next Steps

- **Snapshot network access:** `snap-vm-ubuntu-01-bcp` currently keeps the default **`AllowAll` (Public endpoints)** access setting on the snapshot resource itself (the VM has no public IP). In production, restrict this under *Settings → Networking* using Private Endpoints or disable public access.
- **Encryption keys:** The snapshot uses a platform-managed key (PMK). For regulated workloads, consider customer-managed keys (CMK) via a Disk Encryption Set.
- **Recovery validation:** Perform a restore test from `snap-vm-ubuntu-01-bcp` to a temporary disk/VM and measure actual Recovery Time Objective (RTO).
- **Additional evidence (optional):** Add a cropped screenshot of `nsg-data-isolated` inbound rules displaying rule `4000 Deny-All-Inbound-ZeroTrust` with the **Action** column fully visible.




[🇬🇧 English](README.md) | **🇵🇱 Polski**

---

# Moduł 05 — Bezpieczeństwo sieci Zero Trust i BCP (Azure)

Celem modułu było ograniczenie zewnętrznej powierzchni ataku maszyny wirtualnej **`vm-ubuntu-01`** w środowisku Azure projektu **Mazovia FinTech** zgodnie z zasadami **Zero Trust** (segmentacja sieci, filtrowanie ruchu na poziomie podsieci oraz usunięcie bezpośredniej ekspozycji na Internet) oraz utworzenie strefowo nadmiarowego punktu odtwarzania dysku pod **plan ciągłości działania (BCP)**.

Wdrożone mechanizmy wspierają zgodność programu z wymogami **EU NIS2**, **DORA** oraz **ISO/IEC 27001:2022** w zakresie izolacji sieciowej, bezpiecznego dostępu administracyjnego i odporności infrastruktury.

## Zakres wykonanych zmian

1. **Segmentacja sieci (`vnet-swedencentral-2`)**
   - Utworzono izolowaną podsieć **`snet-data-isolated`** obok podsieci **`snet-swedencentral-1`** (`172.16.0.0/24`).
   - Wdrożono sieciową grupę zabezpieczeń **`nsg-data-isolated`** i skojarzono ją z podsiecią `snet-data-isolated`.
   - Dodano jawną regułę blokującą cały ruch przychodzący: **`Deny-All-Inbound-ZeroTrust`** (Priorytet: `4000`, Port: `Dowolny`, Protokół: `Dowolny`, Źródło: `Dowolny`, Lokalizacja docelowa: `Dowolny`, Akcja: `Deny`).

2. **Utwardzenie maszyny wirtualnej (`vm-ubuntu-01`)**
   - Usunięto regułę ruchu przychodzącego **`300 SSH`** (`TCP/22`, Źródło: `Dowolne`, Akcja: `Allow`) z grupy **`vmubuntu01nsg199`**.
   - Skojarzono grupę **`vmubuntu01nsg199`** również na poziomie podsieci **`snet-swedencentral-1`**, oprócz interfejsu sieciowego **`vm-ubuntu-01841`** (warstwowe filtrowanie ruchu).
   - Odłączono i całkowicie usunięto publiczny adres IP **`vmubuntu01ip444`** (`4.223.132.206`). Maszyna działa teraz wyłącznie na prywatnym adresie **`172.16.0.4`**, a w grupie zasobów znajduje się host **`vnet-swedencentral-2-bastion`** zapewniający bezpieczny dostęp administracyjny bez otwierania portu SSH w Internecie.

3. **Punkt odtwarzania BCP (migawka dysku OS)**
   - Utworzono pełną migawkę tylko do odczytu **`snap-vm-ubuntu-01-bcp`** dla dysku systemowego **`vm-ubuntu-01_disk1_c7885155d5654c31a433b866a5fd78d5`** (`30 GiB`, `Sweden Central`, utworzona `17.12.2026, 19:21:50`).
   - Konfiguracja: typ **`Pełne`**, magazyn **`HDD w warstwie Standardowa (magazyn strefowo nadmiarowy / ZRS)`**, szyfrowanie **`Klucz zarządzany przez platformę (PMK)`**, status **`Dostępna`** (`100%`, `Succeeded`).

## Porównanie stanu: PRZED vs PO

| Element | Stan PRZED | Stan PO |
| --- | --- | --- |
| **Publiczny adres IP (`vm-ubuntu-01`)** | `4.223.132.206` (`vmubuntu01ip444`) | Brak (zasób usunięty) |
| **Prywatny adres IP** | `172.16.0.4` | `172.16.0.4` |
| **Reguła SSH (`TCP/22`)** | `300 SSH` (`Dowolne` → `Allow`) | Usunięta (zostały 3 reguły domyślne) |
| **Zasięg `vmubuntu01nsg199`** | 0 podsieci, 1 interfejs sieciowy | 1 podsieć (`snet-swedencentral-1`), 1 NIC (`vm-ubuntu-01841`) |
| **Izolowana podsieć danych** | Brak | `snet-data-isolated` + `nsg-data-isolated` (`4000 Deny`) |
| **Migawka BCP dysku OS** | Brak | `snap-vm-ubuntu-01-bcp` (`Pełne`, `30 GiB`, ZRS) |

## Inwentarz zasobów (`RG-Cloud-Lab`)

*Metadane grupy zasobów: `West Europe` (`17` udanych wdrożeń). Wszystkie `11` wdrożonych zasobów znajduje się w regionie **`Sweden Central`**:*

| Zasób | Typ | Rola w laboratorium |
| --- | --- | --- |
| `vnet-swedencentral-2` | Sieć wirtualna | Główna sieć VNet (`snet-swedencentral-1`, `snet-data-isolated`) |
| `vnet-swedencentral-2-bastion` | Bastion | Bezpieczny dostęp administracyjny bez publicznych IP na VM |
| `vm-ubuntu-01` | Maszyna wirtualna | Utwardzony serwer Linux |
| `vm-ubuntu-01841` | Interfejs sieciowy | Karta sieciowa VM (`172.16.0.4`, brak publicznego IP) |
| `vm-ubuntu-01_disk1_c7885155d5654c31a433b866a5fd78d5` | Dysk | Dysk systemowy OS (`30 GiB`) |
| `vmubuntu01nsg199` | Sieciowa grupa zabezpieczeń | Filtrowanie ruchu dla `snet-swedencentral-1` i `vm-ubuntu-01841` |
| `nsg-data-isolated` | Sieciowa grupa zabezpieczeń | Jawna blokada ruchu przychodzącego dla `snet-data-isolated` |
| `snap-vm-ubuntu-01-bcp` | Migawka | Pełna strefowo nadmiarowa kopia dysku OS pod BCP |
| `law-mazovia-sec-01` | Obszar roboczy Log Analytics | Centralny magazyn logów i telemetrii |
| `dcr-ubuntu-syslog-01` | Reguła zbierania danych | Przesyłanie logów syslog z `vm-ubuntu-01` |
| `SecurityInsights(law-mazovia-sec-01)` | Rozwiązanie | Warstwa SIEM / analizy bezpieczeństwa |

## Dokumentacja wizualna

### 1. Stan przed utwardzeniem (publiczny IP i otwarty port SSH 22)
![Stan sieci vm-ubuntu-01 przed utwardzeniem](screenshots/05_01_vm_networking_before.png.png)

### 2. Stan po utwardzeniu (brak publicznego IP, usunięty SSH, NSG na podsieci i NIC)
![Stan sieci vm-ubuntu-01 po utwardzeniu](screenshots/05_02_vm_networking_after.png.png)

### 3. Migawka dysku systemowego BCP (`snap-vm-ubuntu-01-bcp`)
![Właściwości migawki snap-vm-ubuntu-01-bcp](screenshots/05_03_bcp_snapshot.png.png)

### 4. Podsumowanie grupy zasobów (`RG-Cloud-Lab` — 11/11 zasobów)
![Podsumowanie zasobów w RG-Cloud-Lab](screenshots/05_04_rg_summary.png.png)

## Ryzyka rezydualne i kolejne kroki

- **Dostęp sieciowy do migawki:** we właściwościach `snap-vm-ubuntu-01-bcp` pozostawiono domyślne ustawienie **`Publiczne punkty końcowe (AllowAll)`** dla samego zasobu migawki (maszyna wirtualna nie ma publicznego IP). Na produkcji należy ograniczyć je w *Ustawienia → Sieć* przez prywatny punkt końcowy (Private Endpoint) lub wyłączyć dostęp publiczny.
- **Klucze szyfrowania:** migawka używa klucza zarządzanego przez platformę (PMK). W przypadku środowisk regulowanych warto rozważyć klucze zarządzane przez klienta (CMK) z użyciem Disk Encryption Set.
- **Walidacja odtworzenia:** kolejnym krokiem BCP jest próbne utworzenie dysku/maszyny z `snap-vm-ubuntu-01-bcp` i zmierzenie rzeczywistego czasu odtworzenia (RTO).
- **Opcjonalne uzupełnienie dowodów:** warto dodać przycięty zrzut reguł przychodzących `nsg-data-isolated` z w pełni widoczną kolumną **Akcja** dla reguły `4000 Deny-All-Inbound-ZeroTrust`.
