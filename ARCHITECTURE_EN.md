# Architecture & Database Schema

**English** | [Русский](ARCHITECTURE_RU.md) | [Overview](README.md)

## Service Topology

| Container | Role | Port / Exposure | Persistent Volume |
|---|---|---|---|
| `soc-postgres` | PostgreSQL 18 (`postgres:18-alpine`) central DB & task queues | Internal `5432` | `postgres_data:/var/lib/postgresql/data` |
| `soc-proxy` | Nginx TLS termination & HTTP→HTTPS redirect | Published `${HTTPS_PORT:-8443}:443`, `${HTTP_PORT:-8080}:80` | `./certs:/etc/nginx/certs` |
| `soc-hub` | FastAPI backend, WebSocket server, Web UI (`index.html` + `i18n.js`) | Internal `8000` | `hub_data:/app/data`, `shared_data:/app/shared` |
| `soc-siem-collector` | MaxPatrol 10 polling, event packing, anonymization & LLM worker | Outbound only | `siem_data:/app/data`, `shared_data:/app/shared` |
| `soc-edr-collector` | Kaspersky OSMP alerts/IOA polling, event packing & LLM worker | Outbound only | `edr_data:/app/data`, `shared_data:/app/shared` |

All services communicate over the isolated Docker bridge network `soc-net`.

## Concurrency & Resilience

- **Connection Pooling:** `hub/db.py` manages a `psycopg_pool.ConnectionPool` (`min_size=2`, `max_size=15`, `dict_row`).
- **Async Offloading:** Blocking DB, filesystem, and OSMP HTTP calls inside FastAPI `async def` handlers and `ws_logs_stream()` run via `asyncio.to_thread()`.
- **Tail Log Streaming:** `read_tail_lines()` reads backwards in 128 KB binary chunks (1 MB cap) so large log files never stall WebSocket connections.
- **Session Activity Throttle:** `last_activity_at` writes are throttled to once per 60 seconds.
- **Special-Character Passwords:** `get_database_url()` builds DSNs from separate `POSTGRES_*` env vars and encodes `user`, `password`, and `dbname` with `urllib.parse.quote(..., safe="")`.

## PostgreSQL 18 Advisory Locks

Two fixed `bigint` advisory lock keys coordinate concurrent workers:

1. **`ANON_MAPPING_ADVISORY_LOCK_KEY`** (`hub/anonymizer.py`): Serializes allocation of new pseudonyms under `pg_advisory_xact_lock`, preventing collisions with `ANY(%s)` checks and `ON CONFLICT DO NOTHING RETURNING`.
2. **`LLM_RATE_LIMIT_ADVISORY_LOCK_KEY`** (`hub/app.py` + collectors): Enforces the global `lm_request_interval_sec` (`0..600s`) across **both** `soc-siem-collector` and `soc-edr-collector` by advancing `lm_next_allowed_ts` atomically.

## Database Schema (20 Tables, 21 Base Indexes)

All runtime state is stored in PostgreSQL 18 (zero SQLite at runtime). Boolean-like flags use `SMALLINT` (`0`/`1`) for API/UI compatibility.

### Core & Auth
- `verdicts` — Triaged SIEM/EDR alerts, LLM summaries, analyst overrides, read flags, metadata
- `settings` — Key-value configuration (LLM, retention, rate limit, isolation, notifications)
- `users` — Accounts, hashed passwords, roles (`admin` / `analyst`), permissions, TOTP secrets
- `sessions` — Active session tokens and `last_activity_at` timestamps
- `mfa_challenges` — Short-lived TOTP/MFA step-up tokens
- `passkeys` — WebAuthn credential public keys, sign counters, device labels
- `passkey_challenges` — Ephemeral WebAuthn registration/auth challenges

### Collectors & Durable Queues
- `siem_servers` — MaxPatrol 10 connection profiles & savepoint configs
- `edr_servers` — Kaspersky OSMP connection profiles & scopes
- `siem_tasks` — Durable SIEM processing queue (`FOR UPDATE SKIP LOCKED`, partial indexes)
- `edr_tasks` — Durable EDR processing queue (`FOR UPDATE SKIP LOCKED`, partial indexes)

### Verdict Engine
- `rule_hints` — Per-rule analyst guidance injected into LLM prompts
- `alert_exclusions` — Pre-LLM suppression/auto-classification rules
- `verdict_matrix_rules` — Deterministic post-LLM verdict mapping rules

### Anonymization & Audit
- `anon_mappings` — Deterministic original ↔ pseudonym dictionary
- `anon_rules` — Custom regex/literal anonymization rules
- `ad_assets` — Synchronized Active Directory users & computers
- `llm_audit_log` — Bounded audit log of sanitized prompts and responses (`trim_audit_log()`)

### Active Response
- `isolation_assets` — Cached Kaspersky OSMP host inventory & isolation status
- `isolation_audit_log` — Full audit trail of isolate/release actions

## Backup & Restore

```bash
# Backup PostgreSQL 18 database
docker exec -t soc-postgres pg_dump -U soc_hub -d soc_hub > backup_$(date +%F).sql

# Restore into a fresh PostgreSQL 18 container
docker exec -i soc-postgres psql -U soc_hub -d soc_hub < backup_YYYY-MM-DD.sql
```
