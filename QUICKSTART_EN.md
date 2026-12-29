# Quick Start & Deployment Guide

**English** | [Русский](QUICKSTART_RU.md) | [Overview](README.md)

## Requirements

- Linux / Windows (WSL2) host with **Docker Engine** and **Docker Compose v2**
- Minimum recommended: **2 vCPU, 4 GB RAM, 20 GB disk** (excluding your LLM host)
- Network access to:
  - Your **OpenAI-compatible LLM endpoint** (LM Studio, Ollama, vLLM, or cloud API)
  - **MaxPatrol 10 SIEM** API (optional, if using `siem-collector`)
  - **Kaspersky OSMP / EDR** API (optional, if using `edr-collector`)

## 1. Clone & Configure `.env`

```bash
git clone https://github.com/kurbob/soc-ai-hub.git
cd soc-ai-hub
cp .env.example .env
```

Edit `.env` and set strong unique values:

```env
HTTPS_PORT=8443
HTTP_PORT=8080
TLS_SAN=IP:192.168.1.50,DNS:soc.company.local

ADMIN_USERNAME=admin
ADMIN_PASSWORD=ReplaceWithStrongPassword!
HUB_API_KEY=ReplaceWithRandomApiKey

POSTGRES_DB=soc_hub
POSTGRES_USER=soc_hub
POSTGRES_PASSWORD=ReplaceWithStrongPgPassword!

LM_STUDIO_URL=http://host.docker.internal:1234
LM_STUDIO_MODEL=
LM_MAX_CONTEXT_TOKENS=128000
LM_REQUEST_INTERVAL_SEC=0
```

> **Note:** Special characters (`@`, `:`, `/`, `%`, `#`, `&`) in `POSTGRES_PASSWORD` are URL-encoded automatically by `get_database_url()`.

> If you leave `ADMIN_PASSWORD` empty, a random password is generated once on first boot and written to `soc-hub` logs and `/app/data/initial_admin.txt`.

## 2. Build & Start the Stack

```bash
docker compose up -d --build
docker compose ps
```

Check hub startup logs:

```bash
docker compose logs -f hub
```

Wait until `soc-postgres` reports `healthy` and `soc-hub` starts listening on port `8000`.

## 3. Initial Web UI Setup

1. Open `https://<your-host>:8443` (accept the self-signed certificate or mount your CA-signed cert in `./certs/cert.pem` and `./certs/key.pem`).
2. Switch language (**RU / EN**) on the login screen if desired, then sign in with your admin account.
3. Go to **Settings → LLM Settings**:
   - Select provider/URL, click **Test & load models**, pick your model.
   - Set **Model context window (tokens)** matching your deployed model.
   - Set **Delay between LLM requests (0–600s)** if your LLM provider enforces rate limits (applies globally across SIEM and EDR).
4. Go to **Settings → SIEM (MaxPatrol 10)** and/or **Settings → EDR (Kaspersky OSMP)** and add your API endpoints and tokens.
5. Go to **Settings → General → Module Control** and start the SIEM / EDR polling modules.
6. Go to **Settings → Anonymizer & AD** to review anonymization rules (enable fail-closed mode if using a cloud LLM).
7. Go to **Settings → Users & TOTP** to create analyst accounts and enable **TOTP 2FA** or **Passkey / WebAuthn**.

## 4. Custom TLS Certificate (Recommended for Passkeys)

Place your certificate and private key in `./certs/`:

```text
./certs/cert.pem
./certs/key.pem
```

Then restart only the proxy container:

```bash
docker compose restart proxy
```

## 5. Updating & Backups

```bash
# Backup database before upgrading
docker exec -t soc-postgres pg_dump -U soc_hub -d soc_hub > backup_$(date +%F).sql

# Pull updates and rebuild
git pull
docker compose up -d --build
```
