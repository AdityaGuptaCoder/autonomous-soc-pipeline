# Autonomous AI-Augmented SOC Pipeline

An end-to-end, portable Security Operations Center (SOC) pipeline combining **Wazuh SIEM/FIM**, **NetAlertX**, **Grafana**, and **Google Gemini AI** to automate Tier-1 File Integrity Monitoring (FIM) alert triage and unify network asset visibility in a single real-time dashboard.

> Built as a Final-Year VIII Semester Major Project (Institute of Advance Computing, SAGE University, Indore).

## Architecture

``text
Windows Endpoint (Wazuh Agent + Grafana :3000)
   |  TCP 1514/1515 (Encrypted FIM Events)
   v
Ubuntu VM (VirtualBox NAT 127.0.0.1)
   |-- Wazuh Manager + OpenSearch Indexer (:9200)
   |-- NetAlertX Docker Container (:20211 / :20212)
   |-- Python AI Forwarder Service (:8010)
          |  HTTPS (Structured JSON)
          v
Google Gemini API (gemini-3.5-flash-lite -> gemini-3.1-flash-lite -> local-fallback)
``text

## Key Engineering Highlights

- **Network-Independent Portable Lab (NAT + `127.0.0.1`):** Works across home Wi-Fi, campus Wi-Fi, and mobile hotspots without breaking IPs, TLS certificates, or Grafana URLs.
- **Multi-Model AI Failover & Local Fallback:** Automatically fails over from `gemini-3.5-flash-lite` to `gemini-3.1-flash-lite` on HTTP `429`/`503`, and degrades to deterministic local scoring if offline.
- **Hardened Log Tailing & Deduplication:** Binary file reading (`rb`), partial-line rewind, atomic `state.json` writes, and a 5,000-entry SHA-256 `event_id` deduplication cache.
- **Security-First Design:** Read-only `grafana_reader` OpenSearch role with TLS CA validation, separate API keys per trust boundary, and `INCLUDE_FILE_DIFF=false`.

## Repository Structure

- `forwarder/wazuh_airia_forwarder.py` - Patched Python FIM-to-Gemini forwarder & REST API
- `deploy/wazuh-airia-forwarder.service` - Hardened systemd unit
- `deploy/docker-compose.netalertx.yml` - NetAlertX Docker deployment
- `grafana/autonomous-soc-pipeline.dashboard.json` - Exported Grafana dashboard
- `docs/dashboard-screenshot.png` - Dashboard preview
- `.env.example` - Sanitized environment template (no real secrets)

