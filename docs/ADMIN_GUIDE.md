# Administrator & Security Operations Guide

## 1. Configuration Environment Variables (`SECPLATFORM_`)

All runtime settings in [config.py](file:///c:/Users/aryan/projects/projsec/backend/app/core/config.py) load from environment variables or a local `.env` file using prefix `SECPLATFORM_`:

| Variable | Default | Purpose |
|---|---|---|
| `SECPLATFORM_DATA_DIR` | `./data` | Root directory for SQLite WAL DB, logs, artefacts, keys, and offline intel |
| `SECPLATFORM_ENVIRONMENT` | `dev` | Runtime mode (`dev`, `test`, `prod`); `prod` disables `mock_scanner` |
| `SECPLATFORM_PACKAGING_PROFILE` | `wizard_default` | `wizard_default`, `oem_commercial`, or `open_distribution` |
| `SECPLATFORM_SAST_PROFILE` | `semgrep_open_rules` | `semgrep_open_rules`, `opengrep_open_rules`, or `semgrep_user_local_rules` |
| `SECPLATFORM_TOOLS_DIR` | `None` | Optional directory of pre-installed scanner executables (`gitleaks`, `nmap`, `trivy`, `semgrep`, `nuclei`, `checkov`, etc.) |
| `SECPLATFORM_SAST_RULES_DIR` | `None` | Directory of audited open-source or custom SAST YAML rules |
| `SECPLATFORM_AI_ENABLED` | `false` | Optional read-only local AI explanation helper; strictly disabled by default |
| `SECPLATFORM_LINUX_WORKER_URL` | `None` | HTTP endpoint for Controlled Linux Analysis Worker (e.g. `http://127.0.0.1:8744`) |
| `SECPLATFORM_WORKER_TOKEN` | — | Shared HMAC token (`>= 16` chars) authenticating requests to the Linux Analysis Worker |

## 2. Database Maintenance & Backups

- Persistence uses SQLite in `WAL` mode (`busy_timeout=5000ms`, `foreign_keys=ON`) serialised through a single-writer thread (`DatabaseWriter`).
- `DatabaseWriter.backup(dest_path)` invokes SQLite's online backup API safely without locking readers.
- Schema changes use Alembic (`cd backend && alembic upgrade head`).

## 3. Security Hardening Checklist

1. **Loopback Binding:** Keep `--host 127.0.0.1` unless exposing over an internal TLS reverse proxy with firewall allowlists.
2. **JWT Key Material:** Automatically generated via CSPRNG into `<data_dir>/.keys/jwt_signing.key` (256-bit) on first run when `SECPLATFORM_JWT_SECRET` is unset. Rotate keys cleanly by replacing the secret and restarting the service.
3. **Secret Hygiene:** Raw secrets detected by Gitleaks, Zeek, or firmware extractors are masked (`AKIA************3322`) and SHA-256 salted before DB or log storage. Log handlers apply automatic redaction filters for Bearer tokens, passwords, and AWS/GitHub tokens.
4. **RBAC & Brute-Force Protection:** Failed logins lock out after `SECPLATFORM_AUTH_MAX_FAILED_ATTEMPTS` (default `5`) for `SECPLATFORM_AUTH_LOCKOUT_SECONDS` (default `300s`). Admin demotion/deactivation of the last active administrator is blocked.
5. **Audit Trail Integrity:** All authentication failures, denied RBAC requests, scope violations, lifecycle transitions, report downloads, and intel imports append to `audit_logs`.
