# Mazovia FinTech — Enterprise Information Security & GRC Program

End-to-end Cloud Security Engineering, SOC Operations, and Governance, Risk & Compliance (GRC) portfolio designed for a simulated 180-employee FinTech organization operating under **EU NIS2**, **DORA**, and **ISO/IEC 27001:2022** frameworks.

## Author Profile
* **Education:** B.Eng. in Computer Science (Information Systems Security) | Executive MBA in Cybersecurity (in progress)
* **Experience:** IT Security & Risk Internship at Bank Gospodarstwa Krajowego (BGK)
* **Certifications & Training:** Microsoft Cybersecurity Analyst Specialization (SC-200 track)
* **Target Roles:** Cloud Security Engineer, SOC Analyst, IT Security / GRC Specialist & Security Lead

---

## Program Roadmap & Deliverables (Stage I: Microsoft Azure)

| Module | Security Domain | Technical Implementation (Azure) | Executive & GRC Deliverable | Status |
| :--- | :--- | :--- | :--- | :--- |
| **01** | [Identity & Access Management](./01-iam-entra-id-governance/README.md) | Microsoft Entra ID, RBAC (Least Privilege), Cost Governance | Access Control Policy (**ISO 27001 A.5.15–A.5.18**) | Completed |
| **02** | [Cloud Infrastructure & Linux Server Hardening](./02-azure-linux-server-hardening/README.md) | Ubuntu 24.04 LTS, SSH ED25519, UFW, Fail2ban, FinOps Hygiene | Infrastructure Hardening & Baseline Standard (**ISO 27001 A.8.9**) | Completed |
| **03** | [Risk & Compliance Posture](./03-risk-compliance-defender-policy/) | Microsoft Defender for Cloud, Azure Policy, CIS / ISO Benchmarks | Enterprise Risk Register & Remediation Plan (**NIS2**) | In Progress |
| **04** | [Cloud SIEM & Threat Detection](./04-cloud-siem-sentinel-kql/) | Microsoft Sentinel, Log Analytics, Custom KQL Detection Rules | Incident Response Report & Root Cause Analysis | Planned |
| **05** | [Zero-Trust Network & BCP](./05-zero-trust-network-bastion/) | VNet Segmentation, Subnets, NSG Rules, Azure Bastion | High-Level Security Design (HLD) & BCP (**NIS2 Art. 21**) | Planned |
| **06** | [SOAR Automation & Honeypot](./06-soar-honeypot-mitre-nis2/) | Azure Honeypot VM, Sentinel, MITRE ATT&CK, Logic Apps Playbook | Post-Incident Audit & CSIRT Reporting (**NIS2 24h/72h**) | Planned |
| **07** | [Cloud Data & Cryptography](./07-data-protection-key-vault/) | Azure Storage Hardening, Encryption, Azure Key Vault | Data Protection & Key Management Procedure | Planned |
| **08** | [DevSecOps & CI/CD Automation](./08-devsecops-cicd-docker-nginx/) | Docker, Nginx Reverse Proxy, GitHub Actions Automated Deployment | Secure Software Delivery & Change Control Standard (**ISO 27001 A.8.32**) | Planned |
| **09** | [Service Availability & SOC Monitoring](./09-service-availability-uptime-kuma/) | Containerized Uptime Kuma, Endpoint & TLS Monitoring, Alerting | Operational Resilience & SLA Monitoring Procedure (**DORA / NIS2**) | Planned |

---

## Stage II: Hybrid & On-Premises SOC Lab
* **10:** VirtualBox Enterprise Lab (Wazuh SIEM/XDR + Windows Server Active Directory + Kali Linux Attack Simulation).

## OpSec Notice
All Tenant IDs, Subscription IDs, public IP addresses, and credentials are sanitized prior to publication.
