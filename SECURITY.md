# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| 1.x | Yes |

## Reporting a Vulnerability

Do not open public issues for suspected security vulnerabilities.

Instead, report privately using GitHub Security Advisories on this repository or email the maintainer listed on the `JexyDev` GitHub profile. Include:
- Affected component and version/commit
- Steps to reproduce or proof of concept
- Potential security impact (tenant isolation bypass, RBAC escalation, secret exposure, DLP bypass, injection)

We will acknowledge reports within 72 hours and provide a remediation timeline once reproduced.

## Production Hardening Checklist

- Set `NODE_ENV=production` and `AGENTGATE_SEED_DEMO=false`.
- Provide strong, unique random values for `AGENTGATE_SESSION_SECRET` (32+ bytes) and `AGENTGATE_VAULT_KEY` (64 hex chars / 32 bytes).
- Restrict `AGENTGATE_CORS_ORIGINS` to trusted origins only.
- Terminate TLS at a reverse proxy (Caddy/Nginx) and keep PostgreSQL private inside the Docker network.
- Rotate vault encryption keys and scoped API keys periodically.
