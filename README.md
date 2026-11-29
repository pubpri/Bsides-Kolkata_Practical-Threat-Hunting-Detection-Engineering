# ClickFix Threat Hunting & Detection Engineering Lab

A self-contained, hands-on lab for hunting and detecting **ClickFix** (fake CAPTCHA / `Win+R` clipboard execution) attacks using the Elastic Stack, YARA, and Sigma.

All telemetry is synthetically generated using fictitious `.example` domains and RFC 5737 IP addresses. No live malware is included or executed.

---

## What's Inside

* **Elasticsearch & Kibana (v8.15.3):** Pre-configured local SIEM via Docker Compose.
* **Synthetic Attack Dataset (`generator/`):** Loads ~21,000 realistic Windows Sysmon, Security, PowerShell, Defender, and proxy events—including a full ClickFix intrusion chain (`WS-FIN-07`) and realistic false positives (`WS-IT-01`).
* **YARA Test Bench (`yara/`):** Containerized YARA scanner with 3 ClickFix rules tested against inert malicious and benign fixtures.
* **Sigma Rules (`sigma/`):** 4 detection rules covering RunMRU execution, Explorer download cradles, FileFix browser-spawned shells, and browser credential store access.
* **All-in-One Installer (`setup-lab.ps1`):** Automates prerequisite checks, Docker detection/installation, stack startup, dataset loading, and YARA verification.

---

## Prerequisites

* **OS:** Windows 10/11 (PowerShell)
* **RAM:** At least **6 GB free RAM** recommended (Elasticsearch + Kibana)
* **Disk:** At least **10 GB free disk space** (for Docker images and index data)
* **Git:** Installed to clone this repository
* **Docker Desktop:** Required (if not installed, `setup-lab.ps1` can install it automatically via `winget`)

---

## Quick Start (All-in-One Setup)

Open **PowerShell** and run:

```powershell
git clone [https://github.com/romit-on/clickfix-lab.git](https://github.com/romit-on/clickfix-lab.git)
cd clickfix-lab
powershell -ExecutionPolicy Bypass -File .\setup-lab.ps1
