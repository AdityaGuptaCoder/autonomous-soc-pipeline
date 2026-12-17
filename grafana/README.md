# Autonomous AI-Augmented SOC Pipeline

An end-to-end, portable Security Operations Center (SOC) pipeline combining **Wazuh SIEM/FIM**, **NetAlertX**, **Grafana**, and **Google Gemini AI** to automate Tier-1 File Integrity Monitoring (FIM) alert triage and unify network asset visibility in a single real-time dashboard.

> Built as a Final-Year VIII Semester Major Project (Institute of Advance Computing, SAGE University, Indore).

![Dashboard preview](docs/dashboard-screenshot.png)

## Problem Statement

SOC Tier-1 analysts face alert fatigue from high-volume endpoint telemetry. Raw SIEM logs show *what* changed (hashes, paths, rule IDs), but analysts still spend manual time turning events into risk levels and next steps.

This project automates first-pass triage. Real-time Wazuh FIM alerts stream through a hardened Python middleware service to the Google Gemini API, producing structured risk scores, plain-English summaries and prioritized analyst actions inside Grafana, next to a live network asset inventory from NetAlertX.

## Architecture

```text
Windows Endpoint (Wazuh Agent + Grafana :3000)
   |  TCP 1514/1515 (encrypted FIM events)
   v
Ubuntu VM (VirtualBox NAT, 127.0.0.1 port forwards)
   |-- Wazuh Manager + OpenSearch Indexer  (:9200)
   |-- NetAlertX Docker container          (:20211 / :20212)
   |-- Python AI Forwarder service         (:8010)
          |  HTTPS (structured JSON)
          v
Google Gemini API
   gemini-3.5-flash-lite
     -> failover: gemini-3.1-flash-lite
     -> fallback: deterministic local scoring
```

## Key Engineering Highlights

- **Network-independent portable lab (NAT + `127.0.0.1`):** Works across home Wi-Fi, campus Wi-Fi and mobile hotspots without breaking IPs, TLS certificates or Grafana URLs.
- **Multi-model AI failover and local fallback:** Fails over from `gemini-3.5-flash-lite` to `gemini-3.1-flash-lite` on HTTP `429`/`503`, and degrades to deterministic local scoring if the API or internet is unavailable.
- **Hardened log tailing and deduplication:** Binary file reading (`rb`), partial-line rewind, atomic `state.json` writes, and a 5,000-entry SHA-256 `event_id` deduplication cache.
- **Security-first design:** Read-only `grafana_reader` OpenSearch role with TLS CA validation, separate API keys per trust boundary, a least-privilege systemd service, and `INCLUDE_FILE_DIFF=false`.

## Tech Stack

| Layer | Technology | Role |
|---|---|---|
| Endpoint & SIEM | Wazuh 4.14 (Agent, Manager, Indexer) | Real-time Windows FIM telemetry and OpenSearch storage |
| Network discovery | NetAlertX (Docker) | Local device inventory and online status API |
| AI triage middleware | Python 3, Flask, Waitress, systemd | Log tailer, deduplicator, Gemini client, local REST API |
| LLM inference | Google Gemini API | Structured risk scoring, summaries and analyst actions |
| Visualization | Grafana OSS (OpenSearch + Infinity plugins) | Unified SOC dashboard, 10s auto-refresh |

## Dashboard Panels

- **FIM Alerts Count:** total syscheck events in the selected time window
- **Wazuh FIM Event Stream:** live OpenSearch event table
- **NetAlertX Device Inventory:** network assets via the Infinity plugin
- **Latest AI Risk Score:** 0-100 gauge mapped to Low / Medium / High / Critical
- **Gemini AI SOC Triage Report:** alert name, confidence, severity, model used, summary and recommended actions

## Repository Structure

- `forwarder/wazuh_airia_forwarder.py` - Python FIM-to-Gemini forwarder and REST API
- `deploy/wazuh-airia-forwarder.service` - hardened systemd unit
- `deploy/docker-compose.netalertx.yml` - NetAlertX Docker deployment
- `grafana/autonomous-soc-pipeline.dashboard.json` - exported Grafana dashboard
- `docs/dashboard-screenshot.png` - dashboard preview
- `.env.example` - sanitized environment template (no real secrets)

## Quick Start

1. **Provision the VM:** Create a VirtualBox Ubuntu VM (NAT adapter) with host port forwards on `127.0.0.1` for ports 2222, 8443, 9200, 20211, 20212 and 8010.
2. **Deploy Wazuh:** Install Wazuh 4.14, enroll the Windows agent with real-time `<syscheck>` monitoring, and create a read-only `grafana_reader` role.
3. **Launch NetAlertX:** Deploy `deploy/docker-compose.netalertx.yml` and note your API token from NetAlertX settings.
4. **Configure and start the forwarder:**

   ```bash
   sudo cp .env.example /etc/wazuh-airia-forwarder.env
   # Set GEMINI_API_KEY and a generated LOCAL_API_KEY (openssl rand -hex 32)
   sudo chmod 600 /etc/wazuh-airia-forwarder.env
   sudo systemctl enable --now wazuh-airia-forwarder
   ```

5. **Import the dashboard:** Connect the OpenSearch (`:9200`) and Infinity (`:20212`, `:8010`) data sources in Grafana, then import `grafana/autonomous-soc-pipeline.dashboard.json`.
6. **Trigger a live test (Windows PowerShell):**

   ```powershell
   "SOC live triage test $(Get-Date -Format o)" | Set-Content 'C:\path\to\monitored-folder\test.txt'
   ```

> **Security note:** Never commit your real `.env` file, API keys, `analyses.jsonl` or `state.json`. The `.gitignore` in this repo excludes them.

## Credits

Initial lab concept inspired by The Social Dork | Cybersecurity ("End-to-End Security Monitoring and AI Analysis"), substantially re-engineered for portable NAT operation, Google Gemini multi-model failover, atomic binary log tailing and SHA-256 event deduplication.
