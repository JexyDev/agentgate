# Changelog

All notable changes to AgentGate are documented in this file following Keep a Changelog and Semantic Versioning.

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
