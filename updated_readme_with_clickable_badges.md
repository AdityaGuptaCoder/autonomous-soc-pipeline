# Autonomous AI-Augmented SOC Pipeline

**Real-time File Integrity Triage and Network Asset Visibility**

[![Wazuh](https://img.shields.io/badge/Wazuh-4.14-005EB8?logo=wazuh&logoColor=white)](https://wazuh.com/)
[![OpenSearch](https://img.shields.io/badge/OpenSearch-Indexer-005EB8?logo=opensearch&logoColor=white)](https://opensearch.org/)
[![Grafana](https://img.shields.io/badge/Grafana-OSS-F46800?logo=grafana&logoColor=white)](https://grafana.com/)
[![NetAlertX](https://img.shields.io/badge/NetAlertX-Docker-2496ED?logo=docker&logoColor=white)](https://github.com/jokob-sk/NetAlertX)
[![Python](https://img.shields.io/badge/Python-3-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Gemini](https://img.shields.io/badge/Google%20Gemini-API-8E75B2?logo=googlegemini&logoColor=white)](https://ai.google.dev/)
[![VirtualBox](https://img.shields.io/badge/VirtualBox-NAT%20Lab-183A61?logo=virtualbox&logoColor=white)](https://www.virtualbox.org/)
[![Ubuntu](https://img.shields.io/badge/Ubuntu-Server-E95420?logo=ubuntu&logoColor=white)](https://ubuntu.com/server)

An end-to-end, portable Security Operations Center (SOC) pipeline that combines **Wazuh SIEM/FIM**, **NetAlertX**, **Grafana** and **Google Gemini AI** to automate Tier-1 File Integrity Monitoring (FIM) alert triage and unify network asset visibility in a single real-time dashboard.

> Final-Year VIII Semester Major Project, Institute of Advance Computing (Core), SAGE University, Indore.

![Dashboard preview](docs/dashboard-screenshot.png)

## Table of Contents

[Problem](#problem-statement) | [Solution](#solution-overview) | [Architecture](#architecture) | [AI Triage Flow](#ai-triage-flow) | [Sample Output](#sample-ai-triage-output) | [Highlights](#key-engineering-highlights) | [Stack](#tech-stack) | [Repo Structure](#repository-structure) | [Quick Start](#quick-start) | [Security](#security) | [Roadmap](#roadmap) | [Credits](#credits)

## Problem Statement

SOC Tier-1 analysts face alert fatigue from high-volume endpoint telemetry. On the lab laptop alone, Wazuh raised **270 FIM alerts in 24 hours**, mostly background Windows activity. A SIEM shows *what* changed (hashes, paths, rule IDs), but analysts still spend manual time turning each event into a risk level and a next step.

## Solution Overview

1. **Detect:** the Wazuh agent watches Windows folders in real time and ships FIM events to the Wazuh Manager and OpenSearch Indexer.
2. **Triage:** a hardened Python service tails the alert log, removes duplicates and asks Google Gemini for a structured verdict.
3. **Visualize:** Grafana shows FIM events, the AI triage report, a 0-100 risk gauge and a NetAlertX device inventory on one auto-refreshing dashboard.

## Architecture

![Architecture diagram](docs/architecture.png)

## AI Triage Flow

![AI triage flow](docs/triage-flow.png)

## Sample AI Triage Output

Produced by a live test edit to a monitored file (Wazuh rule level 7):

| Field | Value |
|---|---|
| alert_name | FIM Integrity Checksum Changed in User Downloads |
| file_event | modified |
| model_used | gemini-3.5-flash-lite |
| confidence | High |
| severity | Low (risk score 15 / 100) |
| recommended_actions | Verify with the user that the modification was intentional; confirm whether the monitored directory is part of an active administrative or testing procedure; review surrounding FIM events. |

## Key Engineering Highlights

- **Portable NAT lab (`127.0.0.1`):** VirtualBox NAT port forwards replace fragile bridged IPs, so the lab runs on home Wi-Fi, campus Wi-Fi or a mobile hotspot without changing IPs, TLS certificates or Grafana URLs.
- **Multi-model AI failover:** automatic switch from `gemini-3.5-flash-lite` to `gemini-3.1-flash-lite` on HTTP `429`/`503`, then a deterministic local fallback if the API is unreachable. Failover was proven live during testing.
- **Hardened log tailing:** binary reads (`rb`), partial-line rewind, atomic `state.json` writes and a 5,000-entry SHA-256 `event_id` cache. A replay bug that analysed one alert 56 times was fixed, so **1 alert = 1 Gemini call**.
- **Security-first design:** read-only `grafana_reader` OpenSearch role with TLS CA validation, separate keys per trust boundary, a least-privilege systemd service and `INCLUDE_FILE_DIFF=false`.

## Tech Stack

| Layer | Technology | Role |
|---|---|---|
| Endpoint and SIEM | Wazuh 4.14 (Agent, Manager, Indexer) | Real-time Windows FIM telemetry, OpenSearch storage |
| Network discovery | NetAlertX (Docker) | Device inventory and online status API |
| AI middleware | Python 3, Flask, Waitress, systemd | Log tailer, deduplicator, Gemini client, REST API |
| LLM inference | Google Gemini API (Flash-Lite models) | Risk score, summary, recommended actions |
| Visualization | Grafana OSS (OpenSearch + Infinity plugins) | Unified SOC dashboard, 10 s refresh |
| Platform | VirtualBox, Ubuntu VM, NAT | Portable, network-independent lab |

## Dashboard Panels

- **FIM Alerts Count:** syscheck events in the selected time window
- **Wazuh FIM Event Stream:** live OpenSearch event table
- **Gemini AI SOC Triage Report:** alert name, confidence, severity, model, summary, actions
- **Latest AI Risk Score:** 0-100 gauge (Low / Medium / High / Critical)
- **NetAlertX Device Inventory:** network assets via the Infinity plugin

## Repository Structure

```text
autonomous-soc-pipeline/
├── forwarder/wazuh_airia_forwarder.py     # FIM-to-Gemini forwarder and REST API
├── deploy/
│   ├── wazuh-airia-forwarder.service      # hardened systemd unit
│   └── docker-compose.netalertx.yml       # NetAlertX deployment
├── grafana/autonomous-soc-pipeline.dashboard.json
├── docs/
│   ├── architecture.png
│   ├── triage-flow.png
│   ├── dashboard-screenshot.png
│   └── SECURITY.md
├── .env.example                           # sanitized template (no secrets)
└── .gitignore
```

## Quick Start

1. **Provision the VM:** VirtualBox Ubuntu VM on a NAT adapter with host port forwards on `127.0.0.1` for 2222, 8443, 9200, 20211, 20212 and 8010.
2. **Deploy Wazuh:** install Wazuh 4.14, enroll the Windows agent with real-time `<syscheck>` monitoring and create a read-only `grafana_reader` role.
3. **Launch NetAlertX:** run `deploy/docker-compose.netalertx.yml` and note the API token from its settings.
4. **Configure and start the forwarder:**

   ```bash
   sudo cp .env.example /etc/wazuh-airia-forwarder.env
   # set GEMINI_API_KEY and a generated LOCAL_API_KEY (openssl rand -hex 32)
   sudo chmod 600 /etc/wazuh-airia-forwarder.env
   sudo systemctl enable --now wazuh-airia-forwarder
   ```

5. **Import the dashboard:** add OpenSearch (`:9200`) and Infinity (`:20212`, `:8010`) data sources in Grafana, then import `grafana/autonomous-soc-pipeline.dashboard.json`.
6. **Trigger a live test (Windows PowerShell):**

   ```powershell
   "SOC live triage test $(Get-Date -Format o)" | Set-Content 'C:\path\to\monitored-folder\test.txt'
   ```

   Within 10-20 seconds the Gemini AI SOC Triage Report panel shows the new analysis.

## Security

Never commit `.env` files, API keys, `analyses.jsonl` or `state.json`; `.gitignore` excludes them. Keep the lab on local/NAT access only. AI triage output is advisory and should be reviewed by a human. See [docs/SECURITY.md](docs/SECURITY.md).

## Roadmap

- [x] Real-time FIM to Gemini triage with failover and deduplication
- [x] Unified Grafana dashboard with NetAlertX inventory
- [ ] Filter low-value Windows registry churn (forward only higher-severity events)
- [ ] MITRE ATT&CK mapping and richer endpoint telemetry
- [ ] Evaluation tests for the final outcome (Software Copyright or Research Paper)

## Credits

Initial lab concept inspired by *The Social Dork | Cybersecurity* ("End-to-End Security Monitoring and AI Analysis"), substantially re-engineered for portable NAT operation, Gemini multi-model failover, atomic binary log tailing and SHA-256 event deduplication.