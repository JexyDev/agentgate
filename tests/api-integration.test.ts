import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { describe, it } from "node:test";
import { createRequestHandler } from "../src/api/router.js";
import { TokenBucketRateLimiter } from "../src/core/rate-limiter.js";
import { openDatabase } from "../src/db/database.js";
import { AgentGateRepository } from "../src/db/repository.js";
import { DEMO_PASSWORD, seedTenantData } from "../src/db/seed.js";
import { McpGateway } from "../src/mcp/gateway.js";

function createTestApp() {
  const db = openDatabase(":memory:");
  const repo = new AgentGateRepository(db);
  const vaultKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  const sessionSecret = "test-session-secret-0123456789abcdef";
  seedTenantData(repo, vaultKey, { includeDemoUsers: true });
  const gateway = new McpGateway(repo, new TokenBucketRateLimiter());
  const handler = createRequestHandler({
    repo,
    gateway,
    sessionSecret,
    vaultKeyRaw: vaultKey,
    allowedOrigins: ["http://localhost:5173"],
    staticDir: "/nonexistent",
    seedDemo: true,
    webhookAllowPrivate: false,
    webhookFetchImpl: async () => new Response("ok", { status: 200 }),
  });
  const server = http.createServer(handler);
  return { db, repo, server };
}

async function reqJson(
  baseUrl: string,
  path: string,
  options: {
    method?: string;
    token?: string;
    body?: unknown;
    headers?: Record<string, string>;
  } = {},
) {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(options.headers ?? {}),
  };
  if (options.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }
  const res = await fetch(`${baseUrl}${path}`, {
    method: options.method ?? "GET",
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const text = await res.text();
  const json = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  return { status: res.status, json, headers: res.headers };
}

describe("AgentGate HTTP API & MCP Gateway E2E", () => {
  it("enforces auth, RBAC, tenant isolation, MCP JSON-RPC, HITL, vault, and audit integrity", async () => {
    const app = createTestApp();
    await new Promise<void>((resolve) => app.server.listen(0, "127.0.0.1", resolve));
    const port = (app.server.address() as AddressInfo).port;
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      // Liveness & readiness
      const health = await reqJson(baseUrl, "/health");
      assert.equal(health.status, 200);
      assert.equal(health.json.status, "ok");
      assert.equal(health.headers.get("x-content-type-options"), "nosniff");

      // Unauthenticated protected route -> 401
      const unauth = await reqJson(baseUrl, "/api/v1/dashboard/overview");
      assert.equal(unauth.status, 401);

      // Login as owner, auditor, developer, and second tenant
      const ownerLogin = await reqJson(baseUrl, "/api/v1/auth/login", {
        method: "POST",
        body: { email: "owner@acme.local", password: DEMO_PASSWORD },
      });
      assert.equal(ownerLogin.status, 200);
      const ownerToken = String(ownerLogin.json.token);

      const auditorLogin = await reqJson(baseUrl, "/api/v1/auth/login", {
        method: "POST",
        body: { email: "auditor@acme.local", password: DEMO_PASSWORD },
      });
      const auditorToken = String(auditorLogin.json.token);

      const tenant2Login = await reqJson(baseUrl, "/api/v1/auth/login", {
        method: "POST",
        body: { email: "owner@nusa.local", password: DEMO_PASSWORD },
      });
      const tenant2Token = String(tenant2Login.json.token);

      // Tenant mismatch header -> 403
      const mismatch = await reqJson(baseUrl, "/api/v1/dashboard/overview", {
        token: ownerToken,
        headers: { "X-Tenant-Id": "22222222-2222-4222-8222-222222222222" },
      });
      assert.equal(mismatch.status, 403);

      // Auditor cannot write policies or decide approvals (fail-closed RBAC)
      const auditorWrite = await reqJson(baseUrl, "/api/v1/policies", {
        method: "POST",
        token: auditorToken,
        body: { name: "Sneaky rule", action: "ALLOW" },
      });
      assert.equal(auditorWrite.status, 403);

      // Tenant 2 cannot see Tenant 1 seeded policies/traces
      const t2Traces = await reqJson(baseUrl, "/api/v1/traces", { token: tenant2Token });
      assert.equal(t2Traces.status, 200);
      assert.equal((t2Traces.json.traces as unknown[]).length, 0);

      // MCP JSON-RPC: initialize, tools/list, resources/read (MCP App), tools/call (DENY & ALLOW)
      const init = await reqJson(baseUrl, "/mcp", {
        method: "POST",
        token: ownerToken,
        body: { jsonrpc: "2.0", id: 1, method: "initialize" },
      });
      assert.equal(init.status, 200);
      assert.ok((init.json.result as Record<string, unknown>).protocolVersion);

      const appRes = await reqJson(baseUrl, "/mcp", {
        method: "POST",
        token: ownerToken,
        body: {
          jsonrpc: "2.0",
          id: 2,
          method: "resources/read",
          params: { uri: "ui://agentgate/inspector.html" },
        },
      });
      assert.equal(appRes.status, 200);
      const contents = (appRes.json.result as { contents: Array<{ mimeType: string }> }).contents;
      assert.equal(contents[0]?.mimeType, "text/html;profile=mcp-app");

      const denyCall = await reqJson(baseUrl, "/mcp", {
        method: "POST",
        token: ownerToken,
        body: {
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: {
            name: "shell-runner-mcp__shell_exec",
            agentName: "release-copilot",
            arguments: { command: "rm -rf /" },
          },
        },
      });
      assert.equal(denyCall.status, 200);
      assert.equal((denyCall.json.result as { isError: boolean }).isError, true);

      // HITL Approval flow: simulate refund_payment -> pending -> approve & execute
      const sim = await reqJson(baseUrl, "/api/v1/simulator/evaluate", {
        method: "POST",
        token: ownerToken,
        body: {
          agentName: "billing-triage-bot",
          serverName: "stripe-billing-mcp",
          toolName: "refund_payment",
          arguments: { chargeId: "ch_test_1", amountUsd: 250, reason: "Billing error" },
        },
      });
      assert.equal(sim.status, 200);
      assert.equal(sim.json.decision, "REQUIRE_APPROVAL");
      const approvalId = (sim.json.approval as { id: string }).id;

      const approved = await reqJson(baseUrl, `/api/v1/approvals/${approvalId}/approve`, {
        method: "POST",
        token: ownerToken,
        body: { note: "Verified duplicate invoice with finance." },
      });
      assert.equal(approved.status, 200);
      assert.equal((approved.json.approval as { status: string }).status, "executed");

      // Re-approving executed item fails with 409
      const doubleApprove = await reqJson(baseUrl, `/api/v1/approvals/${approvalId}/approve`, {
        method: "POST",
        token: ownerToken,
        body: { note: "Trying to execute twice" },
      });
      assert.equal(doubleApprove.status, 409);

      // Vault create -> rotate -> never leaks plaintext
      const createdSecret = await reqJson(baseUrl, "/api/v1/vault", {
        method: "POST",
        token: ownerToken,
        body: { name: "TEST_API_SECRET", value: "top_secret_plain_value_999" },
      });
      assert.equal(createdSecret.status, 201);
      assert.ok(!JSON.stringify(createdSecret.json).includes("top_secret_plain_value_999"));
      const secretId = (createdSecret.json.secret as { id: string }).id;
      const rotated = await reqJson(baseUrl, `/api/v1/vault/${secretId}/rotate`, {
        method: "POST",
        token: ownerToken,
        body: { value: "rotated_secret_plain_value_888" },
      });
      assert.equal(rotated.status, 200);
      assert.equal((rotated.json.secret as { version: number }).version, 2);

      // Issue API key and authenticate with X-Api-Key
      const keyRes = await reqJson(baseUrl, "/api/v1/api-keys", {
        method: "POST",
        token: ownerToken,
        body: { name: "ci-runner", role: "auditor", scopes: ["audit:verify"] },
      });
      assert.equal(keyRes.status, 201);
      const rawKey = String(keyRes.json.rawKey);
      const verifyWithKey = await reqJson(baseUrl, "/api/v1/audit/verify", {
        headers: { "X-Api-Key": rawKey },
      });
      assert.equal(verifyWithKey.status, 200);
      assert.equal(verifyWithKey.json.valid, true);

      // API key without scope is rejected with 403
      const blockedByScope = await reqJson(baseUrl, "/api/v1/dashboard/overview", {
        headers: { "X-Api-Key": rawKey },
      });
      assert.equal(blockedByScope.status, 403);

      // Prometheus metrics & OpenAPI
      const metricsRes = await fetch(`${baseUrl}/metrics`);
      assert.equal(metricsRes.status, 200);
      assert.ok((await metricsRes.text()).includes("agentgate_tool_calls_total"));

      const openapi = await reqJson(baseUrl, "/api/v1/openapi.json");
      assert.equal(openapi.status, 200);
      assert.equal(openapi.json.openapi, "3.1.0");

      // v1.2: Pause server -> blocks invocation -> reactivate server
      const serversList = await reqJson(baseUrl, "/api/v1/servers", { token: ownerToken });
      const ghServer = (serversList.json.servers as Array<{ id: string; name: string }>).find(
        (s) => s.name === "github-ops-mcp",
      );
      assert.ok(ghServer);
      const pauseRes = await reqJson(baseUrl, `/api/v1/servers/${ghServer.id}`, {
        method: "PATCH",
        token: ownerToken,
        body: { status: "paused" },
      });
      assert.equal(pauseRes.status, 200);
      const pausedCall = await reqJson(baseUrl, "/api/v1/simulator/evaluate", {
        method: "POST",
        token: ownerToken,
        body: {
          agentName: "release-copilot",
          serverName: "github-ops-mcp",
          toolName: "pr_list",
          arguments: {},
        },
      });
      assert.equal(pausedCall.status, 200);
      assert.equal(pausedCall.json.decision, "DENY");
      await reqJson(baseUrl, `/api/v1/servers/${ghServer.id}`, {
        method: "PATCH",
        token: ownerToken,
        body: { status: "active" },
      });

      // v1.2: Create & delete webhook endpoint
      const newWh = await reqJson(baseUrl, "/api/v1/webhooks", {
        method: "POST",
        token: ownerToken,
        body: {
          name: "Temp Hook",
          url: "https://hooks.example.com/temp",
          events: ["policy.denied"],
        },
      });
      assert.equal(newWh.status, 201);
      const whId = (newWh.json.endpoint as { id: string }).id;
      const delWh = await reqJson(baseUrl, `/api/v1/webhooks/${whId}`, {
        method: "DELETE",
        token: ownerToken,
      });
      assert.equal(delWh.status, 200);

      // v1.2: Revoke API key -> subsequent call rejected 401
      const keyId = (keyRes.json.apiKey as { id: string }).id;
      const revokeRes = await reqJson(baseUrl, `/api/v1/api-keys/${keyId}/revoke`, {
        method: "POST",
        token: ownerToken,
      });
      assert.equal(revokeRes.status, 200);
      const revokedUse = await reqJson(baseUrl, "/api/v1/audit/verify", {
        headers: { "X-Api-Key": rawKey },
      });
      assert.equal(revokedUse.status, 401);
    } finally {
      app.server.close();
      app.db.close();
    }
  });
});
