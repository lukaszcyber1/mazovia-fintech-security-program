# Module 02: Cloud Infrastructure & Linux Server Hardening (Ubuntu 24.04)

## Objective

Provisioning, resource hygiene, and defense-in-depth security hardening of an **Ubuntu 24.04 LTS** virtual machine in **Microsoft Azure** (`Sweden Central`), establishing a resilient and cost-controlled compute baseline.

## Implementation Summary

* **Infrastructure & FinOps Hygiene (`RG-Cloud-Lab`):**
  * Provisioned a `Standard_B2ts_v2` instance (2 vCPUs, 1 GiB RAM) running Ubuntu 24.04 LTS.
  * Audited and purged orphaned NICs, unattached public IPs, and redundant VNets, maintaining a clean 6-resource topology.
  * Enforced VM deallocation (`Stopped (deallocated)`) workflows to eliminate idle compute billing while retaining the static public IP.
* **Cryptographic SSH Authentication (ED25519):**
  * Generated an **ED25519** key pair and deployed the public key to `~/.ssh/authorized_keys` with strict permissions (`700` on `.ssh`, `600` on `authorized_keys`).
  * Disabled password-based logins across both `/etc/ssh/sshd_config` and Azure `cloud-init` overrides (`/etc/ssh/sshd_config.d/*.conf`), verified via `sshd -T`.
* **Host-Based Firewall (UFW):**
  * Configured a strict **default-deny incoming** policy, allowlisting only `22/tcp` (SSH), `80/tcp` (HTTP), and `443/tcp` (HTTPS).
* **Intrusion Prevention (Fail2ban):**
  * Deployed `fail2ban` monitoring `sshd` authentication logs via `systemd` journal to automatically ban brute-force scanning IPs.
* **Memory Stability (2 GiB Swap):**
  * Provisioned a persistent `2 GiB` swap file (`/swapfile`, permissions `600`, mounted via `/etc/fstab`) to prevent OOM terminations on a 1 GiB RAM instance.

## Verification Commands

```bash
sudo ufw status verbose
sudo fail2ban-client status sshd
sudo sshd -T | grep passwordauthentication
free -h
```

## Verification Evidence

![Server Hardening Verification](./hardening-verification.png)

![Firewall & Swap Verification](./firewall-and-swap.png)
