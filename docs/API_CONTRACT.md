# API Contract — AgentGate REST API v1 & MCP Gateway

A live OpenAPI 3.1 document is served at `GET /api/v1/openapi.json`.

## Authentication
- **Session token:** `Authorization: Bearer <token>` returned by `POST /api/v1/auth/login` (HMAC-SHA256 signed, 12-hour TTL).
- **API key:** `X-Api-Key: ag_live_...` or `Authorization: Bearer ag_live_...` (SHA-256 hashed at rest, scoped per permission).
- **Tenant guard:** Optional `X-Tenant-Id` header must match the authenticated principal's tenant (`403 TENANT_MISMATCH` otherwise).

## Error envelope
```json
{
  "error": {
    "code": "FORBIDDEN",
    "message": "Role \"auditor\" lacks required permission \"policies:write\"."
  }
}
```

## Public & observability endpoints
- `GET /health` — liveness probe (`200 { status: "ok" }`)
- `GET /ready` — readiness probe verifying DB access
- `GET /metrics` — Prometheus exposition format
- `GET /api/v1/openapi.json` — OpenAPI 3.1 specification
- `GET /api/v1/auth/demo-info` — lists local demo accounts only when `AGENTGATE_SEED_DEMO=true`
- `POST /api/v1/auth/login` — `{ email, password, tenantSlug? }`

## MCP JSON-RPC 2.0 endpoint
- `POST /mcp` (requires `mcp:invoke`)
  - Methods: `ping`, `initialize`, `tools/list`, `resources/list`, `resources/read`, `tools/call`
  - Tool naming: `<serverName>__<toolName>` (for example `stripe-billing-mcp__refund_payment`).

## Key REST endpoints
- `GET /api/v1/dashboard/overview` (`dashboard:read`)
- `GET /api/v1/traces`, `GET /api/v1/traces/:id` (`traces:read`)
- `POST /api/v1/simulator/evaluate` (`simulator:run`)
- `GET /api/v1/policies`, `POST /api/v1/policies`, `PATCH /api/v1/policies/:id`, `DELETE /api/v1/policies/:id` (`policies:read` / `policies:write`)
- `GET /api/v1/approvals`, `POST /api/v1/approvals/:id/approve`, `POST /api/v1/approvals/:id/reject` (`approvals:read` / `approvals:decide`)
- `GET /api/v1/servers`, `POST /api/v1/servers`, `PATCH /api/v1/servers/:id`, `POST /api/v1/servers/:id/proxy-call` (`servers:read` / `servers:write` / `mcp:invoke`)
- `GET /api/v1/agents`, `POST /api/v1/agents`, `POST /api/v1/agents/:id/quarantine`, `POST /api/v1/agents/:id/restore`
- `GET /api/v1/vault`, `POST /api/v1/vault`, `POST /api/v1/vault/:id/rotate`, `POST /api/v1/vault/:id/revoke`
- `GET /api/v1/webhooks`, `POST /api/v1/webhooks`, `DELETE /api/v1/webhooks/:id`, `GET /api/v1/webhooks/deliveries`, `POST /api/v1/webhooks/deliveries/:id/replay`
- `GET /api/v1/audit`, `GET /api/v1/audit/verify`, `GET /api/v1/audit/export?format=json|csv`
- `GET /api/v1/members`, `POST /api/v1/members`, `PATCH /api/v1/members/:id`
- `GET /api/v1/api-keys`, `POST /api/v1/api-keys`, `POST /api/v1/api-keys/:id/revoke`
