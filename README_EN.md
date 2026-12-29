# SOC AI Hub — English Documentation

[Back to Landing](README.md) | [Русский](README_RU.md)

**SOC AI Hub** is a self-hosted AI alert triage dashboard and collector stack designed for SOC teams operating **Positive Technologies MaxPatrol 10 (SIEM)** and **Kaspersky OSMP / EDR**.

## Core Capabilities

1. **Multi-Source Alert Collection & Queues**
   - Connect multiple **MaxPatrol 10 (SIEM)** and **Kaspersky OSMP / XDR (`GET /xdr/api/v1/alerts`)** servers with per-server polling intervals and extraction of related events, assets, and indicators.
   - `soc-siem-collector` and `soc-edr-collector` enqueue work in PostgreSQL 18 tables `siem_tasks` and `edr_tasks` using `FOR UPDATE SKIP LOCKED`, partial indexes, batch stale-task recovery, and periodic cleanup.
   - Start/stop polling modules and clear LLM queues directly from the Web UI without restarting containers.

2. **Privacy-First Anonymization & Active Directory Sync**
   - **Active Directory (LDAP / LDAPS / StartTLS)** export imports **domains, user accounts, full names, workstations, servers, phone numbers**, and optionally **AD groups**, with `RootDSE` auto-discovery for `Base DN`, optional TLS cert verification, and scheduled or manual sync.
   - **9 masking categories:** AD objects & custom dictionary, **IPv4/CIDR** (`198.18.0.0/15`, internal-only RFC1918/CGNAT or all IPv4), **MAC** (`02:00:00:xx:xx:xx`), **IPv6** (`2001:db8::/32`), **Windows SID** (preserving RID), **Email** (`user-XXXX@zone-XXXX.example`), **DOMAIN\\user** (`ntdom-XXXX\\user-XXXX`), **SPNs** (`HOST/...`, `MSSQLSvc/...` keeping service class & port), and **profile paths** (`C:\\Users\\<user>`, `/home/<user>`).
   - Advisory-lock protected (`pg_advisory_xact_lock`) allocation, automatic **deanonymization** of LLM replies, custom replacement dictionary, exclusion list, dictionary viewer, **fail-closed** mode, **LLM Audit Inspector** (last 10–500 prompts with optional original comparison), and an interactive **Sandbox**.

3. **LLM Analysis, Rate Limiting & Prompt Templates**
   - Presets for **LM Studio**, **Ollama** (`/v1` & `/api/chat`), and **OpenAI-compatible APIs** (vLLM, OpenAI, OpenRouter, LiteLLM) with **Test & load models** discovery.
   - Configurable worker threads (`1–16`), temperature (`0.0–2.0`), **context budget** (`LM_MAX_CONTEXT_TOKENS`) event packing, and a **shared global LLM rate limit** (`LM_REQUEST_INTERVAL_SEC`, `0..600s`) across SIEM and EDR via PostgreSQL.
   - One-click **L3 SOC / DFIR** recommended system prompt templates (**RU / EN**) inside **Settings → LLM Settings**.

4. **Verdict Engine, Playbooks & Guardrails**
   - Supports `TP`, **BTP (Benign True Positive)**, `SUSPICIOUS`, and `FP` with structured JSON output (`response_format=json_object` + automatic fallback).
   - Guardrails: confidence thresholds, mandatory evidence check, block auto-FP/BTP when `events_count=0` (IOA alerts), and critical-pattern/asset protection lists.
   - **Rule hints (Playbooks)**, **pre-LLM exclusions**, **1–5 analyst few-shot examples**, and a built-in **Decision Matrix Tester**.

5. **Active Response (Network Isolation & RBAC)**
   - Isolate and release hosts via Kaspersky OSMP (`netIsolateOn / netIsolateOff`) from verdict cards (asset cache + **live OSMP lookup**, including SIEM incidents) or via **manual host isolation**.
   - Default timeout (`1h`–`24h`), per-role RBAC permissions, OSMP asset sync, and filterable isolation audit log with retention control.

6. **Security, Auth, Notifications & Operations**
   - Nginx HTTPS-only reverse proxy (auto-generated SAN cert), idle session timeout, **TOTP 2FA**, **WebAuthn / Passkey** biometric login (`RP ID`, UV requirement, optional TOTP bypass), installable **PWA** (Desktop/Mobile modes), and auto-propagating **`HUB_API_KEY`** rotation.
   - Real-time notifications via **Telegram** and **ntfy** (public or self-hosted, Access Token, Basic Auth, SSL verification, per-verdict filters, test send, extensible `hub/notifier.py`).
   - Configurable retention and manual cleanup for verdicts, logs, and isolation audit logs; live WebSocket log viewer with search, level filter, and autoscroll; instant **RU / EN switcher** and **4 visual themes** (`SOC Pro`, `Classic`, `Techno Glass`, `Editorial`).

## Next Steps

- [Quick Start & Deployment](QUICKSTART_EN.md)
- [Architecture & Database Schema](ARCHITECTURE_EN.md)
- [FAQ & Troubleshooting](FAQ_EN.md)
- [Security Policy](SECURITY.md)

---

> **Disclaimer:** This is an unofficial community project created for educational and automation purposes. It is not affiliated with, endorsed, or supported by Positive Technologies or Kaspersky Lab.
