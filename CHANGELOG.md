# Changelog

All notable changes to AgentGate are documented in this file following Keep a Changelog and Semantic Versioning.

## [1.4.0] - 2026-12-28

### Added
- **Modular architecture refactor (SRP):**
  - Split `src/db/repository.ts` (1,469 lines) into `src/db/mappers.ts`, `src/db/repos/governance-repo.ts`, `src/db/repos/registry-repo.ts`, `src/db/repos/observability-repo.ts`, and a thin facade `src/db/repository.ts`.
  - Split `src/api/router.ts` (1,032 lines) into `src/api/routes/context.ts`, `src/api/routes/governance-routes.ts`, `src/api/routes/registry-routes.ts`, `src/api/routes/observability-routes.ts`, and a lean dispatcher `src/api/router.ts` (<210 lines).
- **Performance optimizations:** Per-tenant policy list cache with write invalidation (`GovernanceRepository`) and pre-compiled glob regex cache (`src/core/policy-engine.ts`).
- **Shannon entropy DLP detector (`src/core/dlp.ts`):** Flags unknown high-entropy API tokens (`>= 32` chars, mixed classes, entropy `>= 4.2`) while skipping UUIDs, hex digests, and URLs.
- **Persistent `Idempotency-Key` support:** Added `idempotency_keys` table (SQLite + PostgreSQL 16 RLS migration `004_idempotency_keys.sql`) protecting `POST /api/v1/policies` and `POST /api/v1/approvals/:id/approve|reject`.
- **Registry HTTP Proxy Test UI:** Interactive panel on `http` MCP servers to send policy-checked proxy calls with optional active Vault secret injection.

### Fixed
- **Policy cache immutability (`src/db/repos/governance-repo.ts`):** Deep-clone `argPatterns` arrays returned from the per-tenant cache so callers cannot mutate cached rules.
- **URL query/fragment DLP inspection (`src/core/dlp.ts`):** Narrowed URL skip rule to URL paths (`[^\s?#]*`) so unknown high-entropy secrets inside query parameters or fragments are still redacted.
- **OpenAPI `Idempotency-Key` docs (`src/api/openapi.ts`):** Added reusable `IdempotencyKey` header parameter documentation on `POST /api/v1/policies` and `POST /api/v1/approvals/{id}/approve|reject`.

## [1.2.0] - 2026-12-28

### Added
- **Full CRUD & UI/API parity:**
  - `PATCH /api/v1/servers/:id` (pause/activate/degrade MCP servers) — paused servers and retired agents are now actively blocked in Stage 1 of `McpGateway`.
  - `DELETE /api/v1/webhooks/:id` to remove webhook endpoints cleanly.
  - **Registry UI:** Register AI Agent form, Register MCP Server form (`http`/`sandbox`/`stdio`), and Pause/Activate server controls.
  - **Webhooks UI:** Add Webhook Endpoint form with event selector chips, one-time signing secret preview, and delete action.
  - **Team & RBAC UI:** Add Member form, inline role/status controls (honoring `409 LAST_OWNER_PROTECTED`), complete permission matrix (all scopes), expanded API key role options, and Revoke API key button.
  - **Audit UI:** Export JSON button alongside formula-safe Export CSV.
- Integration tests covering server pause enforcement, webhook deletion, and API key revocation.

## [1.1.1] - 2026-12-28

### Fixed
- **SSRF defense bypasses (`src/core/webhooks.ts`):** Strip IPv6 brackets and trailing root dots before host checks; block `[::1]`, `[::ffff:...]`, ULA (`fc00::/7`), link-local IPv6 (`fe80::/10`), CGNAT (`100.64.0.0/10`), `0.x.x.x`, `*.local`, and `*.internal`.
- **SQLite `LIMIT NaN` crash (`src/api/http-utils.ts`, `src/db/repository.ts`, `src/api/router.ts`):** Added `parsePositiveIntParam` and finite integer bounds in repository queries so `?limit=abc` returns HTTP `200` instead of crashing with `datatype mismatch`.
- **HTTP proxy bugs (`src/mcp/http-proxy.ts`, `src/api/router.ts`):** Report exact `attemptsMade` on early 4xx breaks, handle empty/non-JSON `200` responses cleanly, reject revoked Vault secrets (`409 SECRET_REVOKED`), and enforce live rate limiting + trace logging on `POST /api/v1/servers/:id/proxy-call`.
- **Policy prototype traversal (`src/core/policy-engine.ts`):** Restrict argument lookups to own properties (`hasOwnProperty`) and block `__proto__`/`constructor`/`prototype`, plus exhaustive `never` switch check.
- **Static SPA path-prefix guard (`src/api/router.ts`):** Enforce `path.sep` boundary when checking `dist-web/` paths.
- **Stdio vault key & config validation (`src/mcp/stdio.ts`, `src/server.ts`, `src/api/http-utils.ts`):** Remove hardcoded predictable fallback vault key in stdio mode, validate `PORT` integer bounds (`1–65535`), and log unexpected `500` errors server-side.
- **Last-owner protection & version sync (`src/api/router.ts`, `src/shared/version.ts`):** Prevent disabling/demoting the last active `owner` (`409 LAST_OWNER_PROTECTED`) and centralize `APP_VERSION` across `/health`, OpenAPI, and MCP `initialize`.
- **DLP NIK precision (`src/core/dlp.ts`):** Validate plausible Indonesian NIK day/month digits to avoid false positives on unrelated 16-digit IDs.

## [1.1.0] - 2026-12-27

### Added
- Remote HTTP MCP upstream proxy (`src/mcp/http-proxy.ts`) with SSRF defense, timeout/bounded retry backoff, and in-memory AES-256-GCM Vault secret header injection (`Authorization: Bearer <secret>`).
- PostgreSQL 16 + `FORCE ROW LEVEL SECURITY` transaction helper (`src/db/postgres-adapter.ts`) binding `app.current_tenant_id` per transaction via `set_config(..., true)`.
- `POST /api/v1/servers/:id/proxy-call` REST endpoint for policy-checked remote MCP calls with DLP scanning and audit logging.
- Unit & integration tests (`tests/upstream-proxy.test.ts`) verifying live HTTP upstream header injection, transient HTTP 503 retry recovery, SSRF blocking, and RLS transaction commit/rollback behavior.

## [1.0.0] - 2026-12-27

### Added
- Multi-tenant MCP JSON-RPC 2.0 gateway (`POST /mcp` and standalone `agentgate-mcp` stdio server) with 5-stage interception pipeline.
- Built-in SEP-1865 MCP App UI resource (`ui://agentgate/inspector.html`).
- Declarative policy engine (`ALLOW`, `DENY`, `REQUIRE_APPROVAL`, `REDACT`) with priority ordering, glob matching, risk thresholds, and argument predicates.
- DLP & PII redaction scanner (AWS keys, OpenAI/GitHub/Bearer tokens, JWTs, Luhn-verified credit cards, emails, Indonesian NIK).
- Human-in-the-Loop (HITL) approval workflow with state machine (`pending -> approved -> executed`, `rejected`, `expired`), TTL expiry, and mandatory reviewer reason.
- AES-256-GCM encrypted Secret Vault with key rotation metadata and masked previews.
- Tamper-evident SHA-256 hash-chain audit log with cryptographic integrity verification and formula-safe CSV/JSON export.
- HMAC-SHA256 signed webhook delivery engine with exponential backoff and Dead-Letter Queue (DLQ) replay.
- Fail-closed 5-role RBAC (`owner`, `security_admin`, `developer`, `approver`, `auditor`) and scoped API keys (`ag_live_...`).
- PostgreSQL 16 + Row-Level Security (RLS) production migrations alongside zero-setup `node:sqlite` runtime persistence.
- React 19 + Vite 6 + Tailwind CSS 4 web control plane (10 views including live trace waterfall, HITL queue, policy simulator, vault, audit verifier, RBAC matrix).
- Full engineering documentation suite (`PRD`, `SRS`, `SAD`, `BACKLOG`, `API_CONTRACT`, `DATA_DICTIONARY`, `THREAT_MODEL`, `TEST_PLAN`, `DEPLOYMENT_RUNBOOK`, `PERFORMANCE_BENCHMARK`, ADRs, portfolio pack).
- Multi-stage non-root `Dockerfile`, `docker-compose.yml` (PostgreSQL 16 + AgentGate), and GitHub Actions CI/CD workflows.
