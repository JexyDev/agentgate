# Engineering Backlog — AgentGate v1.2.0

## Epics & User Stories

### Epic 1 — Security Core & Multi-Tenancy
- **US-1.1:** As a `security_admin`, I want every tool argument scanned and redacted for secrets/PII so credentials never leak into logs or upstream tools.
  - *Given* an invocation containing an AWS key or Indonesian NIK, *when* evaluated by the gateway, *then* the raw value is replaced with `[REDACTED:...]` and recorded as a DLP finding.
  - *Status:* Done (`src/core/dlp.ts`, `tests/crypto-and-dlp.test.ts`).
- **US-1.2:** As an `owner`, I want strict tenant isolation and fail-closed 5-role RBAC so no member or cross-tenant caller can escalate privileges.
  - *Given* a caller supplying a mismatched `X-Tenant-Id` or an `auditor` posting to `/api/v1/policies`, *when* processed by middleware, *then* HTTP `403` is returned.
  - *Status:* Done (`src/api/auth-middleware.ts`, `tests/api-integration.test.ts`).

### Epic 2 — MCP Gateway, Policy Engine & HITL Approvals
- **US-2.1:** As a `developer`, I want to connect MCP clients over HTTP JSON-RPC 2.0 or stdio and inspect tool schemas including the SEP-1865 MCP App UI resource.
  - *Status:* Done (`src/mcp/gateway.ts`, `src/mcp/stdio.ts`, `src/mcp/mcp-app.ts`).
- **US-2.2:** As an `approver`, I want high-risk calls paused in a queue until I approve or reject them with a written reason.
  - *Given* a `pending` approval, *when* approved with a note, *then* it transitions `pending -> approved -> executed` and cannot be executed a second time (`409`).
  - *Status:* Done (`src/core/state-machine.ts`, `src/api/router.ts`, `web/src/pages/ApprovalsPage.tsx`).

### Epic 3 — Secret Vault, Webhooks DLQ & Tamper-Evident Audit
- **US-3.1:** As a `security_admin`, I want upstream credentials encrypted with AES-256-GCM and rotatable by version without exposing plaintext.
  - *Status:* Done (`src/core/crypto.ts`, `web/src/pages/VaultPage.tsx`).
- **US-3.2:** As an `auditor`, I want to verify the SHA-256 hash chain and export formula-safe CSV logs.
  - *Status:* Done (`src/core/audit-chain.ts`, `src/core/csv.ts`, `web/src/pages/AuditPage.tsx`).
- **US-3.3:** As an operator, I want HMAC-signed webhook delivery with DLQ replay.
  - *Status:* Done (`src/core/webhooks.ts`, `web/src/pages/WebhooksPage.tsx`).

### Epic 4 — Control Plane UI, DevOps & CI/CD
- **US-4.1:** As a user, I want a responsive dark-mode web dashboard covering Overview, Traces, Approvals, Policies & Simulator, Registry, Vault, Webhooks, Audit Chain, and Team/RBAC.
  - *Status:* Done (`web/src/`).
- **US-4.2:** As a maintainer, I want automated GitHub Actions CI, Docker image verification, non-root container builds, and documented deployment/runbook guides.
  - *Status:* Done (`.github/workflows/`, `Dockerfile`, `docker-compose.yml`).

## Completed in v1.1.0 – v1.2.0
- **v1.1.0:** Remote HTTP MCP upstream proxy (`src/mcp/http-proxy.ts`) with AES-256-GCM Vault secret injection, bounded retry backoff, and PostgreSQL 16 `FORCE RLS` transaction helper (`src/db/postgres-adapter.ts`).
- **v1.1.1:** Security bug-hunt hardening (`tests/bug-hunt-regressions.test.ts`): IPv6/IPv4-mapped/CGNAT/trailing-dot/`.local`/`.internal` SSRF blocking, SQLite `LIMIT NaN` guard, policy prototype traversal prevention, revoked Vault secret rejection (`409`), last-owner protection (`409`), and refined NIK validation.
- **v1.2.0:** Full CRUD UI/API parity (`PATCH /api/v1/servers/:id` with active pause enforcement in `McpGateway`, `DELETE /api/v1/webhooks/:id`, Registry/Webhooks/Team/Audit UI forms and CSV/JSON export).

## Roadmap (v1.3+ candidates)
- Wire full live PostgreSQL repository adapter using `pg` alongside `node:sqlite` (migrations and RLS helper already prepared).
- OpenTelemetry OTLP exporter for Jaeger/Grafana Tempo/SigNoz.
- Playwright browser E2E test suite in CI.
