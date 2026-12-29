# SOC AI Hub — English Documentation

[Back to Landing](README.md) | [Русский](README_RU.md)

**SOC AI Hub** is a self-hosted AI alert triage dashboard and collector stack designed for SOC teams operating **Positive Technologies MaxPatrol 10 (SIEM)** and **Kaspersky OSMP / EDR**.

## Core Capabilities

1. **Multi-Source Alert Collection**
   - `soc-siem-collector` polls MaxPatrol 10 incidents/events, persists savepoints, and enqueues work in PostgreSQL table `siem_tasks`.
   - `soc-edr-collector` polls Kaspersky OSMP alerts/IOA events and enqueues work in PostgreSQL table `edr_tasks`.
   - Both collectors use `FOR UPDATE SKIP LOCKED`, partial indexes, batch recovery for stale tasks, and periodic cleanup.

2. **Privacy-First Anonymization**
   - Before sending alert payloads to an LLM, `soc-hub` replaces sensitive identifiers (hosts, usernames, IPs, domains, custom regex rules) with deterministic pseudonyms.
   - Optional **Active Directory (LDAP/LDAPS)** synchronization imports users and computers for accurate pseudonymization.
   - Advisory-lock protected (`pg_advisory_xact_lock`) allocation prevents pseudonym collisions across concurrent workers.
   - Optional **fail-closed** mode blocks LLM calls if anonymization fails.

3. **LLM Analysis & Rate Limiting**
   - Works with any OpenAI-compatible API endpoint: LM Studio, Ollama, vLLM, LocalAI, or cloud APIs.
   - Configurable **context budget** (`LM_MAX_CONTEXT_TOKENS`) packs as many events as fit while reserving room for system prompt and model output.
   - Shared **global LLM rate limit** (`LM_REQUEST_INTERVAL_SEC`, `0..600s`) coordinates SIEM and EDR collectors through PostgreSQL so combined traffic never exceeds provider limits.

4. **Verdict Engine & Analyst Workflow**
   - Deterministic rules: pre-LLM exclusions, rule hints, and a configurable decision matrix.
   - Interactive web UI with **RU / EN switcher** and **4 visual themes** (`SOC Pro`, `Classic`, `Techno Glass`, `Editorial`).
   - One-click **TP / BTP / SUSPICIOUS / FP** classification, analyst notes, read/unread tracking, and retry requests.

5. **Active Response (Network Isolation)**
   - Trigger and release host network isolation in Kaspersky OSMP directly from the verdict card.
   - Role-based access control (RBAC), configurable default timeout, and immutable isolation audit log.

6. **Security & Operations**
   - Nginx HTTPS reverse proxy with automatic self-signed SAN certificate generation (`TLS_SAN`).
   - **TOTP 2FA** (QR enrollment) and **WebAuthn / Passkey** biometric login.
   - Real-time notifications via **Telegram** and **ntfy**.
   - Live WebSocket log viewer for `hub`, `siem-collector`, and `edr-collector`.

## Next Steps

- [Quick Start & Deployment](QUICKSTART_EN.md)
- [Architecture & Database Schema](ARCHITECTURE_EN.md)
- [FAQ & Troubleshooting](FAQ_EN.md)
- [Security Policy](SECURITY.md)

---

> **Disclaimer:** This is an unofficial community project created for educational and automation purposes. It is not affiliated with, endorsed, or supported by Positive Technologies or Kaspersky Lab.
