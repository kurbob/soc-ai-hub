# SOC AI Hub

**English** | [Русский](README_RU.md)

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-18-336791.svg)](https://www.postgresql.org/)
[![Docker Compose](https://img.shields.io/badge/Docker-Compose-2496ED.svg)](docker-compose.yml)

**SOC AI Hub** is a self-hosted AI alert triage dashboard and orchestration stack for **Positive Technologies MaxPatrol 10 (SIEM)** and **Kaspersky OSMP / EDR**. It collects incidents and alerts, anonymizes sensitive identifiers (hosts, users, IPs, domains) before sending payloads to an OpenAI-compatible LLM (LM Studio, Ollama, vLLM, or cloud APIs), applies deterministic verdict logic, stores everything in **PostgreSQL 18**, and supports operator-approved **host network isolation**, **TOTP + WebAuthn/Passkey 2FA**, and real-time **Telegram / ntfy** alerts.

> **UI Languages:** Instant **RU / EN** switcher built directly into the login screen and **Settings → General**.

---

## Architecture Overview

```text
                       HTTPS :8443 (HTTP :8080 -> redirect)
                                        |
                              [ soc-proxy (nginx) ]
                                        |
                               [ soc-hub (FastAPI) ]
                        /           |            \
                       /            |             \
       [ soc-postgres (PG 18) ]  [ shared_data ]  [ Web UI / WebSocket ]
        20 tables + task queues   logs & API key   RU/EN + 4 themes
              /           \
             /             \
[ soc-siem-collector ]   [ soc-edr-collector ]
   MaxPatrol 10 API        Kaspersky OSMP API
   (siem_tasks queue)      (edr_tasks queue)
              \             /
               \           /
        OpenAI-compatible LLM API
      (shared global rate-limit via PG)
```

---

## Key Features

### SIEM / EDR Collection & Task Queues
- **Multi-Server Polling** — connect multiple **MaxPatrol 10 (SIEM)** and **Kaspersky OSMP / XDR (`GET /xdr/api/v1/alerts`)** servers with per-server polling intervals and related events, assets, and indicators extraction.
- **Unified PostgreSQL 18 Backend** — 20 relational tables (verdicts, users, sessions, MFA, passkeys, anonymizer mappings & audit log, rule hints, exclusions, isolation logs, and durable `siem_tasks` / `edr_tasks` queues using `FOR UPDATE SKIP LOCKED`, partial indexes, batch stale-task recovery, and periodic cleanup).
- **Runtime Module Control** — start/stop SIEM and EDR polling and clear LLM queues directly from the Web UI without restarting Docker containers.

### Privacy-First Anonymization & Active Directory Sync
- **Active Directory (LDAP / LDAPS / StartTLS) Export** — connects to Domain Controllers (IP/FQDN, port `389`/`636`, optional TLS certificate verification, auto-detected `Base DN` via `RootDSE`) to import **domains, user accounts, full names, workstations, servers, phone numbers**, and optionally **AD groups**, with scheduled auto-sync or manual trigger.
- **9 Masking Categories** — AD objects & custom dictionary terms; **IPv4/CIDR** (preserving `/24` structure & last octet in `198.18.0.0/15`, internal-only RFC1918/CGNAT or all IPv4); **MAC** (`02:00:00:xx:xx:xx`); **IPv6** (`2001:db8::/32`); **Windows SID** (preserving RID like `-500`, `-512`, `-1105`); **Email** (`user-XXXX@zone-XXXX.example`); **DOMAIN\\user** (`ntdom-XXXX\\user-XXXX`, even if not yet cached from AD); **SPNs** (`HOST/...`, `MSSQLSvc/...` keeping service class & port); and **user profile paths** (`C:\\Users\\<user>`, `/home/<user>`).
- **Round-Trip Safety** — deterministic pseudonymization protected by `pg_advisory_xact_lock`, automatic **deanonymization** of LLM responses, custom replacement dictionary (`term-XXXX` or explicit alias), exclusion list, dictionary viewer modal, and **fail-closed** mode (blocks LLM calls on anonymization failure).
- **LLM Audit Inspector & Sandbox** — inspect the last 10–500 sanitized prompts, substitution tables, and deanonymized replies (with optional original-text comparison), plus an interactive sandbox to test rules against arbitrary log snippets.

### LLM Integration & Prompt Templates
- **OpenAI-Compatible Providers** — built-in presets for **LM Studio**, **Ollama** (`/v1` & `/api/chat`), and **OpenAI-compatible APIs** (vLLM, OpenAI, OpenRouter, LiteLLM) with **Test & load models** discovery.
- **Concurrency, Context Packing & Rate-Limit** — configurable worker threads (`1–16`), temperature (`0.0–2.0`), automatic event packing within `LM_MAX_CONTEXT_TOKENS` (system prompt & reply tokens reserved), and a **shared global rate-limit** (`0..600s`, `lm_request_interval_sec`) coordinated across SIEM and EDR via PostgreSQL advisory locks.
- **Built-in L3 SOC / DFIR Prompt Templates** — one-click **RU / EN** recommended system prompt buttons inside **Settings → LLM Settings**.

### Verdict Engine, Playbooks & Guardrails
- **Rich Taxonomy & Structured JSON** — `TP`, **BTP (Benign True Positive)**, `SUSPICIOUS`, and `FP` with structured JSON output (`verdict`, `confidence`, `category`, `evidence`, `missing_data`, `summary_md`), `response_format=json_object` support, and automatic fallback.
- **Anti-False-FP Guardrails** — configurable confidence thresholds for `TP` and `FP/BTP`, mandatory evidence check (downgrades to `SUSPICIOUS` if missing), block auto-FP/BTP when `events_count=0` (critical for IOA alerts), and protected critical-pattern/asset lists.
- **Rule Hints (Playbooks), Pre-LLM Exclusions & Few-Shot** — inject sanitized analyst playbooks into prompts (with per-rule auto-FP policy and verdict guidance), suppress/auto-classify known noise before calling the LLM, learn from **1–5 analyst few-shot examples**, and validate rules via the built-in **Decision Matrix Tester**.

### Active Response (Host Network Isolation & RBAC)
- **Kaspersky OSMP Isolation (`netIsolateOn / netIsolateOff`)** — isolate/release hosts directly from verdict cards (resolved via EDR asset cache + **live OSMP lookup**, including SIEM incidents) or via **manual host isolation** without a verdict.
- **RBAC & Audit Trail** — configurable default timeout (`1h`–`24h`), per-role permissions, one-click OSMP asset sync, and filterable isolation audit log with retention control.

### Security, Auth, Notifications & Operations
- **Hardened Access & Mobile PWA** — Nginx HTTPS-only reverse proxy (auto-generated self-signed SAN cert), idle session timeout, **TOTP 2FA**, **Passkey / WebAuthn** biometric login (Android, Face ID / Touch ID, Windows Hello, configurable `RP ID`, UV requirement, optional TOTP bypass), installable **PWA** with Desktop/Mobile modes, and auto-propagating **`HUB_API_KEY`** rotation/generator.
- **Notifications, Retention & Live Logs** — **Telegram** and **ntfy** (public `ntfy.sh` or self-hosted, Access Token, Basic Auth, SSL verification toggle, per-verdict filters, test send, extensible `hub/notifier.py`); configurable auto-retention and manual cleanup for verdicts, logs, and isolation audit records; WebSocket log streaming with search, level filter, and autoscroll.
- **Bilingual UI & Themes** — instant **RU / EN** switcher (`localStorage`, no reload) and **4 UI themes** (`SOC Pro`, `Classic`, `Techno Glass`, `Editorial`).

---

## Quick Start

```bash
git clone https://github.com/kurbob/soc-ai-hub.git
cd soc-ai-hub
cp .env.example .env
# Edit .env: set strong POSTGRES_PASSWORD, ADMIN_PASSWORD, HUB_API_KEY
docker compose up -d --build
```

Open `https://<your-host>:8443`, sign in with `ADMIN_USERNAME` / `ADMIN_PASSWORD`, and configure your LLM endpoint, SIEM, and EDR servers under **Settings**.

---

## Documentation

| Topic | English | Русский |
|---|---|---|
| Overview | [README_EN.md](README_EN.md) | [README_RU.md](README_RU.md) |
| Architecture & DB Schema | [ARCHITECTURE_EN.md](ARCHITECTURE_EN.md) | [ARCHITECTURE_RU.md](ARCHITECTURE_RU.md) |
| Quick Start & Deployment | [QUICKSTART_EN.md](QUICKSTART_EN.md) | [QUICKSTART_RU.md](QUICKSTART_RU.md) |
| FAQ & Troubleshooting | [FAQ_EN.md](FAQ_EN.md) | [FAQ_RU.md](FAQ_RU.md) |
| Security Policy | [SECURITY.md](SECURITY.md) | [SECURITY.md](SECURITY.md) |

---

## License & Third-Party Notices

- **Project License:** Licensed under the [Apache License 2.0](LICENSE) (`Copyright 2026 kurbob`).
- **LGPL-3.0 Python Dependencies:** Installed dynamically via `pip` inside Docker images (unmodified):
  - [`psycopg`](https://www.psycopg.org/) (PostgreSQL driver & connection pool, LGPL-3.0)
  - [`ldap3`](https://github.com/cannatag/ldap3) (Active Directory LDAP client, LGPL-3.0)
- **Trademark Disclaimer:** All product names, logos, and brands mentioned in this repository are property of their respective owners. **Kaspersky** (Kaspersky OSMP / EDR), **Positive Technologies** (MaxPatrol 10), **Microsoft** (Active Directory), **OpenAI**, and **Telegram** are trademarks of their respective companies. This project is an independent open-source integration and is not affiliated with, endorsed by, or sponsored by any of these vendors.

> **Disclaimer:** This is an unofficial community project created for educational and automation purposes. It is not affiliated with, endorsed, or supported by Positive Technologies or Kaspersky Lab.
