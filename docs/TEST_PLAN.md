# Test Plan — AgentGate v1.0.0

## Test layers

1. **Unit tests (`tests/crypto-and-dlp.test.ts`):**
   - `scrypt` password hashing, timing-safe verify, malformed hash rejection.
   - HMAC session token signing, tampering rejection, expiry rejection.
   - AES-256-GCM encryption/decryption round-trip, tampered `authTag` failure, masked preview.
   - Prefixed API key generation & HMAC webhook signature format.
   - DLP scanner covering AWS/OpenAI keys, Indonesian NIK, sensitive object keys, email redaction, and benign pass-through.
   - CSV formula injection neutralization.
2. **Domain logic tests (`tests/policy-and-audit.test.ts`):**
   - Pipe-delimited glob matching (`*export*|*log*`), priority ordering, argument predicates.
   - Fail-safe escalation of unmatched risk `>= 75` to `REQUIRE_APPROVAL`.
   - Dynamic risk score elevation for destructive commands and DLP findings.
   - SHA-256 hash-chain verification (valid, payload tampering, sequence gap).
   - Approval & agent state-machine transition guards.
   - Token-bucket RPM rate limiting and time-based refill.
3. **End-to-end HTTP API & MCP gateway test (`tests/api-integration.test.ts`):**
   - `/health`, security headers, `401` on unauthenticated calls.
   - Multi-tenant login (`acme-cloud` & `nusa-fintech`), `403` on mismatched `X-Tenant-Id`, cross-tenant data isolation.
   - Fail-closed RBAC (`auditor` blocked from `POST /api/v1/policies`).
   - MCP JSON-RPC 2.0 `initialize`, `resources/read` (`ui://agentgate/inspector.html`), `tools/call` (`DENY` returns `isError: true`).
   - HITL flow: `REQUIRE_APPROVAL` -> `approve` -> `executed` -> duplicate approve returns `409`.
   - Secret Vault create & rotate never leaks plaintext.
   - Scoped API key creation, authorized `audit/verify`, unauthorized `403` scope rejection.
   - Prometheus `/metrics` & OpenAPI 3.1 `/api/v1/openapi.json`.
4. **Static & build verification (`scripts/verify-all.sh`):**
   - `tsc --noEmit`, ESLint flat config, Prettier check, `vite build`, and benchmark smoke run.

## Running locally
```bash
npm run verify
```

## Known gap
Browser-driven E2E tests (Playwright clicking through React pages) are planned for v1.1; currently UI compilation is verified via `tsc --noEmit` + `vite build`, and backend APIs are verified via HTTP integration tests.
