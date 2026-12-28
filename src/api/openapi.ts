import { APP_VERSION } from "../shared/version.js";

export function buildOpenApiSpec(): Record<string, unknown> {
  return {
    openapi: "3.1.0",
    info: {
      title: "AgentGate API",
      version: APP_VERSION,
      description:
        "Multi-tenant MCP security gateway, declarative policy engine, HITL approval workflow, AES-256-GCM secret vault, and agent observability control plane.",
    },
    servers: [{ url: "/" }],
    components: {
      parameters: {
        IdempotencyKey: {
          name: "Idempotency-Key",
          in: "header",
          required: false,
          schema: { type: "string", minLength: 4, maxLength: 128 },
          description:
            "Optional client-generated key (4-128 chars) enabling persistent idempotent replay.",
        },
      },
      securitySchemes: {
        bearerAuth: {
          type: "http",
          scheme: "bearer",
          description: "Session token or ag_live_* API key",
        },
        apiKeyHeader: { type: "apiKey", in: "header", name: "X-Api-Key" },
      },
    },
    security: [{ bearerAuth: [] }, { apiKeyHeader: [] }],
    paths: {
      "/health": { get: { summary: "Liveness probe", security: [] } },
      "/ready": { get: { summary: "Readiness probe (DB check)", security: [] } },
      "/metrics": { get: { summary: "Prometheus metrics exposition", security: [] } },
      "/mcp": { post: { summary: "MCP JSON-RPC 2.0 gateway endpoint" } },
      "/api/v1/auth/login": {
        post: { summary: "Authenticate and receive session token", security: [] },
      },
      "/api/v1/auth/me": { get: { summary: "Current authenticated principal and tenant" } },
      "/api/v1/dashboard/overview": {
        get: { summary: "Aggregated KPIs, timeline, risk buckets, and audit status" },
      },
      "/api/v1/traces": { get: { summary: "List and filter intercepted MCP tool traces" } },
      "/api/v1/traces/{id}": { get: { summary: "Fetch single trace with 5-stage pipeline spans" } },
      "/api/v1/simulator/evaluate": {
        post: { summary: "Run tool invocation through live gateway pipeline" },
      },
      "/api/v1/policies": {
        get: { summary: "List tenant policies sorted by priority" },
        post: {
          summary: "Create declarative policy rule",
          parameters: [{ $ref: "#/components/parameters/IdempotencyKey" }],
        },
      },
      "/api/v1/policies/{id}": {
        patch: { summary: "Update or toggle policy rule" },
        delete: { summary: "Delete policy rule" },
      },
      "/api/v1/approvals": { get: { summary: "List HITL approval queue" } },
      "/api/v1/approvals/{id}/approve": {
        post: {
          summary: "Approve pending invocation and execute in sandbox",
          parameters: [{ $ref: "#/components/parameters/IdempotencyKey" }],
        },
      },
      "/api/v1/approvals/{id}/reject": {
        post: {
          summary: "Reject pending invocation with mandatory reason",
          parameters: [{ $ref: "#/components/parameters/IdempotencyKey" }],
        },
      },
      "/api/v1/servers": {
        get: { summary: "List registered MCP servers" },
        post: { summary: "Register MCP server and tools" },
      },
      "/api/v1/servers/{id}": {
        patch: { summary: "Update MCP server status (active, paused, degraded)" },
      },
      "/api/v1/servers/{id}/proxy-call": {
        post: {
          summary:
            "Forward policy-checked JSON-RPC tools/call to HTTP MCP server with optional Vault Bearer injection",
        },
      },
      "/api/v1/agents": {
        get: { summary: "List AI agents" },
        post: { summary: "Register AI agent" },
      },
      "/api/v1/agents/{id}/quarantine": { post: { summary: "Quarantine an agent immediately" } },
      "/api/v1/agents/{id}/restore": { post: { summary: "Restore a quarantined agent" } },
      "/api/v1/vault": {
        get: { summary: "List masked secret metadata" },
        post: { summary: "Encrypt and store secret with AES-256-GCM" },
      },
      "/api/v1/vault/{id}/rotate": {
        post: { summary: "Rotate secret value (increments version)" },
      },
      "/api/v1/vault/{id}/revoke": { post: { summary: "Revoke secret" } },
      "/api/v1/webhooks": {
        get: { summary: "List webhook endpoints" },
        post: { summary: "Create HMAC-signed webhook endpoint" },
      },
      "/api/v1/webhooks/{id}": {
        delete: { summary: "Delete webhook endpoint" },
      },
      "/api/v1/webhooks/deliveries": { get: { summary: "List webhook delivery history and DLQ" } },
      "/api/v1/webhooks/deliveries/{id}/replay": {
        post: { summary: "Replay DLQ or retrying webhook delivery" },
      },
      "/api/v1/audit": { get: { summary: "List SHA-256 hash-chain audit entries" } },
      "/api/v1/audit/verify": {
        get: { summary: "Verify cryptographic integrity of tenant audit chain" },
      },
      "/api/v1/audit/export": { get: { summary: "Export audit logs as JSON or formula-safe CSV" } },
      "/api/v1/members": {
        get: { summary: "List tenant members and RBAC matrix" },
        post: { summary: "Create tenant member" },
      },
      "/api/v1/members/{id}": { patch: { summary: "Update member role or status" } },
      "/api/v1/api-keys": {
        get: { summary: "List API key metadata" },
        post: { summary: "Issue new scoped API key (shown once)" },
      },
      "/api/v1/api-keys/{id}/revoke": { post: { summary: "Revoke API key" } },
    },
  };
}
