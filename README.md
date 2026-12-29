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

- **Unified PostgreSQL 18 Backend** — 20 relational tables (verdicts, users, sessions, MFA, passkeys, anonymizer mappings & audit log, rule hints, exclusions, isolation logs, and durable `siem_tasks` / `edr_tasks` queues using `FOR UPDATE SKIP LOCKED`).
- **Privacy-First Anonymization & AD Sync** — Replaces hostnames, usernames, IPs, FQDNs, and custom patterns with deterministic pseudonyms before any LLM call. Optional Active Directory (LDAP/LDAPS) sync with `pg_advisory_xact_lock` collision safety and fail-closed mode.
- **Shared Global LLM Rate-Limit** — Configure minimum delay (`0..600s`) between LLM requests shared across both SIEM and EDR collectors via PostgreSQL advisory locks (`lm_request_interval_sec`).
- **Context Window Packing** — Automatic event packing within `LM_MAX_CONTEXT_TOKENS` (system prompt and response tokens reserved automatically).
- **Deterministic Verdict Engine** — Combine LLM assessment with per-rule hints, pre-LLM exclusions, and a configurable decision matrix.
- **Host Network Isolation (RBAC)** — Trigger and release host isolation in Kaspersky OSMP directly from verdict cards with granular permissions and full audit trail.
- **Hardened Access Control** — HTTPS-only proxy (auto-generated self-signed SAN cert), idle session timeout, **TOTP 2FA**, **Passkey / WebAuthn** biometric login, and 4 UI themes (`SOC Pro`, `Classic`, `Techno Glass`, `Editorial`).
- **Notifications & Live Logs** — Real-time alerts via **Telegram** and **ntfy** plus WebSocket log streaming for all containers.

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
