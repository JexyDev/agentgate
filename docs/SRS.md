# Software Requirements Specification (SRS) — AgentGate

- **Version:** 1.0.0
- **Date:** December 27, 2026

## 1. Functional requirements

| ID | Requirement | Verification |
| --- | --- | --- |
| FR-01 | The gateway shall accept MCP JSON-RPC 2.0 requests (`ping`, `initialize`, `tools/list`, `resources/list`, `resources/read`, `tools/call`) on `POST /mcp` and stdio. | `tests/api-integration.test.ts` |
| FR-02 | The gateway shall serve a SEP-1865 MCP App UI resource at `ui://agentgate/inspector.html` with MIME type `text/html;profile=mcp-app`. | `tests/api-integration.test.ts` |
| FR-03 | Every tool invocation shall traverse identity/tenant checks, token-bucket rate limiting, DLP redaction, dynamic risk scoring + policy evaluation, and execution gating. | `src/mcp/gateway.ts`, `tests/policy-and-audit.test.ts` |
| FR-04 | Policies shall support priority ordering, `ALLOW`/`DENY`/`REQUIRE_APPROVAL`/`REDACT` actions, pipe-delimited globs (`*export*|*log*`), role filters, minimum risk scores, and argument predicates. | `tests/policy-and-audit.test.ts` |
| FR-05 | Unmatched calls with dynamic risk score `>= 75` shall default to `REQUIRE_APPROVAL`. | `tests/policy-and-audit.test.ts` |
| FR-06 | DLP scanner shall detect and redact AWS keys, OpenAI keys, GitHub tokens, JWTs, bearer secrets, PEM private keys, Luhn-valid credit cards, Indonesian NIK, sensitive key names, and optional email addresses. | `tests/crypto-and-dlp.test.ts` |
| FR-07 | HITL approvals shall follow strict state transitions (`pending -> approved -> executed`, `pending -> rejected`, `pending -> expired`) and require a reviewer note (`>= 4` chars). | `tests/api-integration.test.ts`, `tests/policy-and-audit.test.ts` |
| FR-08 | Secret Vault shall encrypt values with AES-256-GCM (`iv`, `authTag`, `ciphertext`), support versioned rotation and revocation, and never return plaintext through API responses. | `tests/crypto-and-dlp.test.ts`, `tests/api-integration.test.ts` |
| FR-09 | Audit logs shall chain entries per tenant via SHA-256 (`prevHash -> entryHash`) and provide an integrity verification endpoint detecting gaps or tampering. | `tests/policy-and-audit.test.ts`, `tests/api-integration.test.ts` |
| FR-10 | Audit CSV export shall neutralize spreadsheet formula injection prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`). | `tests/crypto-and-dlp.test.ts` |
| FR-11 | RBAC shall enforce 5 roles (`owner`, `security_admin`, `developer`, `approver`, `auditor`) fail-closed across every protected API route and support scoped API keys (`ag_live_...`). | `tests/api-integration.test.ts` |
| FR-12 | Tenant isolation shall reject mismatched `X-Tenant-Id` headers with HTTP `403` and scope every query by `tenant_id`. | `tests/api-integration.test.ts` |
| FR-13 | Webhook delivery shall sign payloads with HMAC-SHA256, apply SSRF private-IP filtering by default, record retries/DLQ state, and allow manual DLQ replay. | `src/core/webhooks.ts`, `src/api/router.ts` |
| FR-14 | Observability endpoints shall expose `/health`, `/ready`, `/metrics` (Prometheus), and `/api/v1/openapi.json` (OpenAPI 3.1). | `tests/api-integration.test.ts` |

## 2. Non-functional requirements

- **NFR-01 Security:** Passwords use `scrypt` + timing-safe comparison. Session tokens use HMAC-SHA256 + expiry. Request bodies are capped at 1 MB. Security headers (`nosniff`, `DENY`, `strict-origin-when-cross-origin`) are sent on every HTTP response.
- **NFR-02 Maintainability:** Strict TypeScript (`noUncheckedIndexedAccess`, `no-explicit-any: error`), Zod boundary validation, ESLint, and Prettier formatting verified in CI.
- **NFR-03 Performance:** In-memory 5-stage pipeline dry-run p95 latency stays below 5 ms on Node.js 22 (measured empirically in `PERFORMANCE_BENCHMARK.md`).
- **NFR-04 Portability:** Zero native compilation required for local runs (`node:sqlite`), with full PostgreSQL 16 + RLS schema provided for container/VPS production deployment.
