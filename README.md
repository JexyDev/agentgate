# AgentGate

Multi-tenant **Model Context Protocol (MCP) security gateway**, declarative policy engine, Human-in-the-Loop (HITL) approval workflow, encrypted secret vault, webhook DLQ engine, and agent observability control plane.

Built with strict **TypeScript**, **Node.js 22**, built-in **`node:sqlite`** (plus **PostgreSQL 16 + RLS** production migrations), **React 19**, **Vite 6**, **Tailwind CSS 4**, **Zod**, **Docker**, and **GitHub Actions CI**.

> **Status note (v1.4.0):** Local runtime persistence uses built-in `node:sqlite` (WAL + foreign keys), alongside PostgreSQL 16 + `FORCE ROW LEVEL SECURITY` migrations (`migrations/postgres/`, including `004_idempotency_keys.sql`) and a transaction helper (`src/db/postgres-adapter.ts`). Remote HTTP MCP upstream proxy forwarding (`src/mcp/http-proxy.ts`) supports AES-256-GCM Vault secret injection and hardened SSRF defenses (`v1.1.1`). Full CRUD UI/API parity (`v1.2.0`), modular SRP repository/router splits, per-tenant policy caching, pre-compiled glob regexes, Shannon-entropy DLP detection, persistent `Idempotency-Key` support, and a Registry HTTP Proxy Test panel are active on `main` (`v1.4.0`).

## Architecture

```mermaid
flowchart LR
  Agent["AI Agent / MCP Client"] -->|"POST /mcp or stdio"| GW["McpGateway (5-Stage Pipeline)"]
  Web["React 19 Control Plane"] -->|"REST API v1"| API["Router & RBAC Guard"]
  API --> GW
  GW --> Limiter["Token Bucket Rate Limiter"]
  GW --> DLP["DLP & PII Redactor"]
  GW --> Policy["Declarative Policy Engine"]
  GW --> Audit["SHA-256 Audit Hash Chain"]
  API --> Vault["AES-256-GCM Secret Vault"]
  API --> WH["HMAC Webhook + DLQ"]
  API --> DB["node:sqlite / PostgreSQL 16 + RLS"]
```

## Key capabilities

- **MCP JSON-RPC 2.0 gateway & stdio mode:** Supports `ping`, `initialize`, `tools/list`, `resources/list`, `resources/read`, and `tools/call` on `POST /mcp` and via `agentgate-mcp` (`src/mcp/stdio.ts`).
- **SEP-1865 MCP App UI resource:** Serves `ui://agentgate/inspector.html` (`text/html;profile=mcp-app`).
- **5-stage interception pipeline:** Identity/tenant/quarantine check, token-bucket RPM limiter, DLP secret & PII redaction (AWS/OpenAI/GitHub tokens, JWTs, Luhn credit cards, Indonesian NIK, sensitive field names, optional emails), dynamic risk scoring + priority policy evaluation, and execution gating.
- **Human-in-the-Loop (HITL) approvals:** State machine (`pending -> approved -> executed`, `rejected`, `expired`) with TTL expiry and mandatory reviewer notes.
- **AES-256-GCM secret vault:** Encrypts upstream credentials at rest with versioned rotation, revocation, and masked previews only.
- **Tamper-evident audit chain:** Per-tenant SHA-256 hash chain with `GET /api/v1/audit/verify` and formula-injection-safe CSV/JSON export.
- **Fail-closed 5-role RBAC:** `owner`, `security_admin`, `developer`, `approver`, `auditor`, plus SHA-256 hashed scoped API keys (`ag_live_...`).
- **Signed webhooks & DLQ replay:** HMAC-SHA256 delivery signatures, SSRF private-network blocking by default, bounded retry metadata, and manual DLQ replay.
- **Observability & API contract:** `/health`, `/ready`, Prometheus `/metrics`, and OpenAPI 3.1 at `/api/v1/openapi.json`.
- **Web control plane (10 views):** Sign-in, Overview dashboard, Live Traces waterfall drawer, HITL Approval Queue, Policy Engine & live Sandbox Simulator, MCP Servers & Agents Registry (with Quarantine/Restore), Secret Vault, Webhooks & DLQ, Audit Chain Verifier, and Team/RBAC Matrix + API Keys.

## Quick start

```bash
git clone https://github.com/JexyDev/agentgate.git
cd agentgate
cp .env.example .env
npm ci
npm run verify
npm run build
npm start
```

Open `http://127.0.0.1:3400`. When `AGENTGATE_SEED_DEMO=true` (local dev default), the sign-in screen exposes sandbox accounts for all 5 roles. Set `AGENTGATE_SEED_DEMO=false` in production.

### Development mode (hot reload)

```bash
npm run dev:api   # API & MCP gateway on :3400
npm run dev:web   # Vite control plane on :5173 (proxies /api & /mcp)
```

### Docker Compose (PostgreSQL 16 + non-root container)

```bash
export AGENTGATE_SESSION_SECRET="$(openssl rand -hex 32)"
export AGENTGATE_VAULT_KEY="$(openssl rand -hex 32)"
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
export AGENTGATE_SEED_DEMO=false
docker compose up -d --build
```

## Verification & measured benchmark

```bash
npm run verify
```

Measured locally on Node.js `v22` (December 28, 2026, `v1.4.0`):

- `npm test`: **27/27 passed across 11 suites** (unit, DLP incl. Shannon entropy & URL query-string redaction, isolated policy cache, hash-chain, state machine, rate limiter, HTTP upstream proxy & SSRF guards, PostgreSQL 16 RLS helper, v1.1.1 bug-hunt regressions, v1.2.0 parity, and v1.4.0 idempotency/entropy/cache tests).
- `npm run typecheck`, `npm run lint`, `npm run format:check`, `npm run build:web`: **0 errors** (`vite build` in `3.40s`).
- `scripts/verify-all.sh` benchmark smoke (`100` iterations, in-memory `node:sqlite`, `dryRun`): **2,270 invocations/sec**, **p50 0.291 ms**, **p95 0.872 ms**, **p99 5.178 ms** (`n=500`: **2,242 invocations/sec**, **p50 0.367 ms**, **p95 0.607 ms**, **p99 2.627 ms**) _(does not measure production network or database RTT)_.

## Documentation

- [Product Requirements Document (PRD)](docs/PRD.md)
- [Software Requirements Specification (SRS)](docs/SRS.md)
- [Software Architecture Document (SAD)](docs/SAD.md)
- [Engineering Backlog](docs/BACKLOG.md)
- [API Contract](docs/API_CONTRACT.md)
- [Data Dictionary (PostgreSQL 16 + RLS)](docs/DATA_DICTIONARY.md)
- [Threat Model (OWASP API & MCP)](docs/THREAT_MODEL.md)
- [Test Plan](docs/TEST_PLAN.md)
- [Performance Benchmark](docs/PERFORMANCE_BENCHMARK.md)
- [Deployment Runbook](docs/DEPLOYMENT_RUNBOOK.md)
- [ADR-0001: Persistence & Architecture](docs/ADR-0001-architecture.md)
- [ADR-0002: Policy Engine & HITL](docs/ADR-0002-policy-and-hitl.md)
- [Portfolio & LinkedIn Content Pack](docs/LINKEDIN_PORTFOLIO_PACK.md)
- [Security Policy](SECURITY.md) | [Contributing](CONTRIBUTING.md) | [Changelog](CHANGELOG.md)

## License

MIT License — see [LICENSE](LICENSE).
