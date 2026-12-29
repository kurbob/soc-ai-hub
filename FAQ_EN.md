# FAQ & Troubleshooting

**English** | [Русский](FAQ_RU.md) | [Overview](README.md)

## `.env` & PostgreSQL 18

### Can `POSTGRES_PASSWORD` contain special characters like `%`, `@`, `:`, `#`, `/`?
Yes. `docker-compose.yml` passes `POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_DB`, `POSTGRES_USER`, and `POSTGRES_PASSWORD` as separate environment variables, and `get_database_url()` encodes `user`, `password`, and `dbname` using `urllib.parse.quote(..., safe="")`. Avoid setting `DATABASE_URL` manually unless you URL-encode special characters yourself.

### How do I back up and restore the database?
```bash
# Backup
docker exec -t soc-postgres pg_dump -U soc_hub -d soc_hub > soc_hub_backup.sql

# Restore
docker exec -i soc-postgres psql -U soc_hub -d soc_hub < soc_hub_backup.sql
```

### How do I check collector queues (`siem_tasks` / `edr_tasks`)?
```bash
docker exec -it soc-postgres psql -U soc_hub -d soc_hub -c "
  SELECT 'siem' AS queue, status, count(*) FROM siem_tasks GROUP BY status
  UNION ALL
  SELECT 'edr'  AS queue, status, count(*) FROM edr_tasks  GROUP BY status
  ORDER BY queue, status;
"
```

---

## LLM, Rate Limits & Context Budget

### My LLM provider enforces a rate limit (e.g., 1 request per minute). How do I prevent 429 errors?
Open **Settings → LLM Settings** and set **Delay between LLM requests (0–600s)** (env `LM_REQUEST_INTERVAL_SEC`). This limit is enforced globally across **both** `soc-siem-collector` and `soc-edr-collector` via PostgreSQL advisory locks (`lm_next_allowed_ts`), so combined requests never fire faster than the configured interval.

### What does `LM_MAX_CONTEXT_TOKENS` control?
It defines the token budget used by collectors when packing raw SIEM/EDR events into an LLM prompt. Space for the system prompt and the model's response is reserved automatically. If an alert has more events than fit into the budget, excess events are truncated and noted in the verdict output.

### What if `soc-hub` cannot reach LM Studio / Ollama on the host?
`docker-compose.yml` maps `host.docker.internal:host-gateway` for collectors. Ensure LM Studio / Ollama binds to `0.0.0.0` (not `127.0.0.1` only) and host firewall allows port `1234` (or `11434`) from the Docker bridge subnet.

### Recommended System Prompt (L3 SOC / DFIR Analyst)
You can paste this template into **Settings → LLM Settings → System prompt** (note: `soc-hub` automatically appends strict JSON output instructions when structured verdict mode is active, so it works seamlessly with the verdict engine):

```text
You are a Senior L3 SOC (Security Operations Center) analyst and Digital Forensics & Incident Response (DFIR) expert.
Your task is to analyze the logs provided below and deliver a well-reasoned verdict: whether the event is a real security incident (True Positive) or a false positive (False Positive).
Analysis rules:
1. Rely strictly on facts from the logs; do not invent missing events. If data is insufficient for a definitive verdict, explicitly state which additional logs or artifacts need to be checked.
2. Pay close attention to: parent and child processes, command-line arguments, network connections (IPs, ports, domains), user accounts, execution timestamps, and privilege/access anomalies. Do not truncate hashes.
3. If the event resembles legitimate administrator or software activity, explain why. If an attack technique is visible, map it to the MITRE ATT&CK matrix.
Response format (strictly follow this structure):
1. **VERDICT:** [Incident (True Positive) / False Positive / Needs further investigation] + confidence level in %.
2. **BRIEF SUMMARY:** 2–3 sentences describing in plain language what happened on the system.
3. **KEY INDICATORS & ARTIFACTS:** bulleted list of suspicious or legitimate indicators from the log (processes, IPs, commands, users).
4. **MITRE ATT&CK TECHNIQUE:** (provide the technique ID and name if it is an attack, or write "Not applicable").
5. **RECOMMENDATIONS:** concrete steps (what to block/isolate for an incident OR how to tune an exclusion rule in SIEM/EDR for a false positive).
Environment context (optional, fill in if relevant): [e.g., Windows Server 2022, domain controller, admins operate via Ansible]
```

> **Note:** Russian version of this recommended prompt is available in [FAQ_RU.md](FAQ_RU.md).

---

## SIEM, EDR & IOA

### Why aren't alerts showing up after adding a SIEM or EDR server?
1. Confirm the module is **Running** in **Settings → General → Module Control**.
2. Open **Logs** in the web UI and inspect `siem-collector.log` / `edr-collector.log`.
3. Verify the API token has read permissions for incidents/alerts (and IOA events for OSMP).

### Why does a verdict say some events were omitted?
The event payload exceeded `LM_MAX_CONTEXT_TOKENS`. Increase `LM_MAX_CONTEXT_TOKENS` if your model supports a larger context window, or tighten alert noise via pre-LLM exclusions.

---

## Anonymizer & Active Directory

### How do I protect data when using an external/cloud LLM?
In **Settings → Anonymizer & AD**, keep anonymization **enabled** and turn on **fail-closed** mode. If anonymization encounters an error, the request to the LLM is aborted instead of leaking raw identifiers.

### How does AD sync work with concurrent workers?
`hub/anonymizer.py` uses `pg_advisory_xact_lock` when assigning new pseudonyms, guaranteeing deterministic 1-to-1 mappings without race conditions across parallel requests.

---

## Network Isolation & RBAC

### Why is the "Isolate" button disabled or hidden?
Check three things:
1. **Network isolation enabled** toggle in **Settings → EDR (Kaspersky OSMP)**.
2. Your user account has isolation permission granted in **Settings → Users & TOTP**.
3. The host has been matched/synced from OSMP (`isolation_assets`).

---

## Authentication (TOTP & Passkeys)

### Passkey / WebAuthn registration fails in the browser.
WebAuthn requires a **trusted HTTPS origin** matching the hostname (`RP ID`). Self-signed certificates or raw IP addresses are rejected by most browsers. Mount a valid CA-signed certificate in `./certs/` and set `WEBAUTHN_RP_ID` if needed.

### I lost my admin password or TOTP device.
Reset password or inspect the initial password file directly on the Docker host:
```bash
docker exec -it soc-hub cat /app/data/initial_admin.txt
```
To reset TOTP for a user directly in PostgreSQL:
```bash
docker exec -it soc-postgres psql -U soc_hub -d soc_hub -c "UPDATE users SET totp_enabled = 0, totp_secret = NULL WHERE username = 'admin';"
```

---

## Notifications (Telegram & ntfy)

### Telegram test message fails.
Verify the bot token, `CHAT_ID`, and that the `soc-hub` container has outbound HTTPS access to `api.telegram.org` (and that the user/group started the bot first). For air-gapped networks, consider self-hosted **ntfy**.

### How do I switch the UI language between Russian and English?
Click **RU / EN** on the login screen or go to **Settings → General → Language**. The preference is saved in browser `localStorage` (`soc_ui_lang`) without reloading the page.
