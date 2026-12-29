# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **SOC AI Hub**, please **do not** open a public issue with exploit details.

Instead, report it privately via GitHub Security Advisories on this repository:
https://github.com/kurbob/soc-ai-hub/security/advisories/new

Please include:
- A clear description of the issue and its impact
- Steps to reproduce or a proof of concept
- Affected components / versions

We will acknowledge receipt and work on a fix as promptly as possible.

## Production Hardening Recommendations

Before exposing SOC AI Hub on an internal or corporate network:

1. **Change all default credentials** in `.env`: `POSTGRES_PASSWORD`, `ADMIN_PASSWORD`, and `HUB_API_KEY`.
2. **Use a trusted TLS certificate** in `./certs/cert.pem` and `./certs/key.pem` (required for browser WebAuthn / Passkey login and recommended for all operators).
3. **Restrict network access** — keep PostgreSQL (`5432`) and `soc-hub` (`8000`) internal to the Docker network `soc-net` (default in `docker-compose.yml`). Publish only HTTPS (`8443`).
4. **Enable 2FA (TOTP) or Passkeys** for all administrator and analyst accounts.
5. **Review anonymizer settings** before using cloud/external LLM providers (`anon_enabled=True` and `anon_fail_closed=True`).
6. **Least-privilege API tokens** — grant SIEM/EDR API tokens only the scopes needed for alert collection and (optionally) host network isolation.
7. **Self-signed internal APIs (`verify=False`)** — collectors and the isolation client disable TLS certificate verification when talking to SIEM/EDR/LLM endpoints to support internal self-signed certificates. In high-security environments, mount your internal root CA and enable strict verification.
8. **Regular backups** — schedule encrypted `pg_dump` backups and keep `.env` out of version control.
