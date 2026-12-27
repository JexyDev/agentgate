# Deployment Runbook — AgentGate

## 1. Local development (zero external services)

```bash
cp .env.example .env
npm ci
npm run verify
npm run build
npm start
```

Open `http://127.0.0.1:3400`. Local sandbox demo accounts are shown on the sign-in screen only when `AGENTGATE_SEED_DEMO=true`.

To run the frontend dev server with hot reload:
```bash
npm run dev:api   # terminal 1 (:3400)
npm run dev:web   # terminal 2 (:5173, proxies /api and /mcp to :3400)
```

To run as a local MCP stdio server for desktop/CLI agents:
```bash
npm run build:api
npm run mcp:stdio
```

## 2. Production Docker Compose (PostgreSQL 16 + non-root container)

1. Generate strong unique secrets outside git:
   ```bash
   export AGENTGATE_SESSION_SECRET="$(openssl rand -hex 32)"
   export AGENTGATE_VAULT_KEY="$(openssl rand -hex 32)"
   export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
   export AGENTGATE_SEED_DEMO=false
   ```
2. Build and launch:
   ```bash
   docker compose up -d --build
   ```
3. Verify health and readiness:
   ```bash
   curl -fsS http://127.0.0.1:3400/health
   curl -fsS http://127.0.0.1:3400/ready
   ```

## 3. Reverse proxy & TLS
Keep port `3400` bound to `127.0.0.1` (as configured in `docker-compose.yml`) and terminate TLS with Caddy or Nginx. Restrict `AGENTGATE_CORS_ORIGINS` to your production origin(s).

## 4. Backup & rollback
- **SQLite data:** use SQLite online `.backup` or stop the service before snapshotting `/data/agentgate.db` (`WAL` checkpoint).
- **PostgreSQL 16:** run `pg_dump -Fc` nightly and test restores regularly in a disposable container.
- **App rollback:** redeploy previous container tag and verify `/health` and `/api/v1/audit/verify`.
