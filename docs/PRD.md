# Product Requirements Document (PRD) — AgentGate

- **Version:** 1.2.0
- **Date:** December 28, 2026
- **Status:** Implemented (v1.2.0 — local runtime on `node:sqlite`, PG16 RLS helper ready)
- **Repository:** `https://github.com/JexyDev/agentgate`

## 1. Problem statement

AI coding assistants and autonomous workflows increasingly invoke external tools over the Model Context Protocol (MCP). Without a central control layer, teams face three recurring operational risks:

1. **Unrestricted execution:** agents can invoke destructive commands (`rm -rf`, `DROP TABLE`, production secret writes) or high-cost actions without approval gates.
2. **Credential and PII leakage:** API keys, bearer tokens, credit card numbers, and national IDs (such as Indonesian NIK) pass straight through tool arguments and logs unredacted.
3. **Zero forensic visibility:** multi-agent systems lack unified latency spans, per-agent rate limits, tenant isolation, and tamper-evident audit logs.

## 2. Market and trend research (December 27, 2026)

Direct inspection of `github.com/trending` confirmed strong developer demand around:

- MCP connectors and tool ecosystems (`Panniantong/Agent-Reach`, `sickn33/agentic-awesome-skills`, `lusor-ai/lusor`, `Thysrael/Horizon`).
- Security and vulnerability harnesses (`openhackai/OpenHack`, `NVIDIA/garak`).
- Agent debugging, evaluation, and observability (`mlflow/mlflow`).
- Self-hosted TypeScript/Node.js SaaS platforms (`HeyPuter/everything`, `immich-app/immich`).

*Limitation recorded:* `threads.com` required login to view search results and `tiktok.com` failed to render without authentication during browser research. No unverified trends were inferred from those two platforms.

## 3. Target users and personas

- **Platform Owner (`owner`):** provisions workspace members, manages API keys, oversees policies, and verifies compliance posture.
- **Security Administrator (`security_admin`):** authors policy rules, configures DLP/webhook alerts, rotates vault secrets, and quarantines misbehaving agents.
- **Developer (`developer`):** registers MCP servers/tools, runs dry-run policy simulations, and inspects traces for owned agents.
- **Approver (`approver`):** reviews pending high-risk tool invocations in the HITL queue and approves or rejects with a written justification.
- **Auditor (`auditor`):** inspects traces, verifies SHA-256 audit hash-chain integrity, and exports CSV/JSON compliance logs.

## 4. Goals and non-goals

### Goals
- Provide a working MCP JSON-RPC 2.0 gateway (`POST /mcp` and stdio binary `agentgate-mcp`) with a 5-stage interception pipeline.
- Enforce multi-tenant isolation, fail-closed 5-role RBAC, scoped API keys, and encrypted-at-rest secret storage.
- Deliver an interactive dark-mode-first web control plane covering overview metrics, trace waterfalls, HITL approvals, policy simulation, agent quarantine, vault rotation, webhook DLQ replay, audit verification, and RBAC matrix management.
- Ship zero-setup local persistence (`node:sqlite`) alongside production PostgreSQL 16 + Row-Level Security (RLS) migrations and Docker Compose.

### Non-goals (v1.2.0)
- Billing/payment processing or hosted multi-region SaaS operations.
- Automatic external social posting or third-party SSO/SAML identity federation.
- Full live PostgreSQL repository replacement (migrations and `FORCE RLS` transaction helper are shipped; local runtime still defaults to `node:sqlite`).

## 5. Success metrics (engineering acceptance)

- All unit, gateway, RBAC, tenant-isolation, upstream proxy, security regression, and HTTP integration tests pass (`23/23` across `10` suites in `npm test`).
- TypeScript strict check (`tsc --noEmit`), ESLint (`no-explicit-any`), Prettier check, backend build, and web build succeed with zero errors.
- Local 5-stage pipeline dry-run benchmark measured on Node 22 (`scripts/benchmark.ts`): recorded in [PERFORMANCE_BENCHMARK.md](./PERFORMANCE_BENCHMARK.md).
- Production container builds as non-root (`agentgate`) with read-only root filesystem support in `docker-compose.yml`.
