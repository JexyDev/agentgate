import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { describe, it } from "node:test";
import { createRequestHandler } from "../src/api/router.js";
import { scanAndRedact } from "../src/core/dlp.js";
import { evaluatePolicies } from "../src/core/policy-engine.js";
import { TokenBucketRateLimiter } from "../src/core/rate-limiter.js";
import { isAllowedWebhookUrl } from "../src/core/webhooks.js";
import { openDatabase } from "../src/db/database.js";
import { AgentGateRepository } from "../src/db/repository.js";
import { DEMO_PASSWORD, seedTenantData } from "../src/db/seed.js";
import { McpGateway } from "../src/mcp/gateway.js";
import { forwardToHttpMcpServer } from "../src/mcp/http-proxy.js";
import { APP_VERSION } from "../src/shared/version.js";
import type { PolicyRecord } from "../src/shared/types.js";

describe("bug-hunt regression tests (v1.1.1)", () => {
  it("blocks IPv6, IPv4-mapped, trailing-dot, CGNAT, and .local/.internal SSRF targets", () => {
    const blockedUrls = [
      "http://[::1]:3400/hook",
      "http://[::ffff:127.0.0.1]/hook",
      "http://[fc00::1]/hook",
      "http://[fe80::1]/hook",
      "http://localhost./hook",
      "http://0x7f000001/hook",
      "http://127.1/hook",
      "http://100.64.0.1/hook",
      "http://0.0.0.0/hook",
      "http://printer.local/hook",
      "http://secrets.internal/hook",
    ];
    for (const url of blockedUrls) {
      assert.equal(isAllowedWebhookUrl(url, false), false, `Expected blocked SSRF URL: ${url}`);
    }
    assert.equal(isAllowedWebhookUrl("https://hooks.example.com/agentgate", false), true);
  });

  it("reports accurate attempts on early 4xx and handles non-JSON 200 responses safely", async () => {
    let calls = 0;
    const server = http.createServer((req, res) => {
      calls += 1;
      if (req.url === "/bad") {
        res.statusCode = 404;
        res.end("Not Found");
        return;
      }
      res.statusCode = 200;
      res.setHeader("Content-Type", "text/plain");
      res.end("plain ok text");
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as AddressInfo).port;

    try {
      const early4xx = await forwardToHttpMcpServer({
        endpoint: `http://127.0.0.1:${port}/bad`,
        toolName: "ping",
        args: {},
        allowPrivate: true,
        maxRetries: 3,
      });
      assert.equal(early4xx.ok, false);
      assert.equal(early4xx.statusCode, 404);
      assert.equal(early4xx.attempts, 1);
      assert.equal(calls, 1);

      const plainOk = await forwardToHttpMcpServer({
        endpoint: `http://127.0.0.1:${port}/plain`,
        toolName: "ping",
        args: {},
        allowPrivate: true,
        maxRetries: 2,
      });
      assert.equal(plainOk.ok, true);
      assert.equal(plainOk.attempts, 1);
      assert.deepEqual(plainOk.result.upstreamResponse, { rawBody: "plain ok text" });
    } finally {
      server.close();
    }
  });

  it("ignores inherited prototype properties during policy argument evaluation", () => {
    const policy: PolicyRecord = {
      id: "p-proto",
      tenantId: "t1",
      name: "Proto check",
      description: "",
      priority: 1,
      enabled: true,
      action: "DENY",
      matchServerGlob: "*",
      matchToolGlob: "*",
      matchRole: null,
      minRiskScore: 0,
      argPatterns: [{ field: "constructor", operator: "contains", value: "function" }],
      hitCount: 0,
      createdBy: "admin",
      createdAt: "2026-12-27T00:00:00.000Z",
      updatedAt: "2026-12-27T00:00:00.000Z",
    };

    const res = evaluatePolicies([policy], {
      serverName: "github-ops-mcp",
      toolName: "pr_list",
      role: "developer",
      riskScore: 10,
      arguments: { repo: "JexyDev/agentgate" },
    });
    assert.equal(res.action, "ALLOW");
  });

  it("reduces false positives for indonesia_nik while still catching valid NIKs", () => {
    const valid = scanAndRedact({ note: "nik=3273011205950001" });
    assert.equal(valid.findings.length, 1);
    assert.equal(valid.findings[0]?.kind, "indonesia_nik");

    const invalidDate = scanAndRedact({ note: "ref=3273019999950001" });
    assert.equal(invalidDate.findings.length, 0);
  });

  it("guards query limit parsing, APP_VERSION, last owner, and revoked vault injection", async () => {
    const db = openDatabase(":memory:");
    const repo = new AgentGateRepository(db);
    const vaultKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    seedTenantData(repo, vaultKey, { includeDemoUsers: true });
    const server = http.createServer(
      createRequestHandler({
        repo,
        gateway: new McpGateway(repo, new TokenBucketRateLimiter()),
        sessionSecret: "test-session-secret-0123456789abcdef",
        vaultKeyRaw: vaultKey,
        allowedOrigins: [],
        staticDir: "/nonexistent",
        seedDemo: true,
        webhookAllowPrivate: true,
      }),
    );
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    try {
      const health = (await (await fetch(`${baseUrl}/health`)).json()) as { version: string };
      assert.equal(health.version, APP_VERSION);

      const loginRes = (await (
        await fetch(`${baseUrl}/api/v1/auth/login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email: "owner@acme.local", password: DEMO_PASSWORD }),
        })
      ).json()) as { token: string; user: { id: string } };
      const headers = {
        Authorization: `Bearer ${loginRes.token}`,
        "Content-Type": "application/json",
      };

      // Non-numeric limit must not throw SQLite datatype mismatch 500
      const tracesBadLimit = await fetch(`${baseUrl}/api/v1/traces?limit=abc&minRisk=xyz`, {
        headers,
      });
      assert.equal(tracesBadLimit.status, 200);
      const auditBadLimit = await fetch(`${baseUrl}/api/v1/audit?limit=NaN`, { headers });
      assert.equal(auditBadLimit.status, 200);

      // Cannot disable or demote the last active owner
      const demoteOwner = await fetch(`${baseUrl}/api/v1/members/${loginRes.user.id}`, {
        method: "PATCH",
        headers,
        body: JSON.stringify({ role: "auditor" }),
      });
      assert.equal(demoteOwner.status, 409);

      // Create HTTP server + revoked secret -> proxy-call must return 409 SECRET_REVOKED
      const createdServer = (await (
        await fetch(`${baseUrl}/api/v1/servers`, {
          method: "POST",
          headers,
          body: JSON.stringify({
            name: "remote-test-mcp",
            transport: "http",
            endpoint: "http://127.0.0.1:9999/mcp",
          }),
        })
      ).json()) as { server: { id: string } };
      const createdSecret = (await (
        await fetch(`${baseUrl}/api/v1/vault`, {
          method: "POST",
          headers,
          body: JSON.stringify({ name: "REVOKED_TEST_KEY", value: "plain_secret_value_123" }),
        })
      ).json()) as { secret: { id: string } };
      await fetch(`${baseUrl}/api/v1/vault/${createdSecret.secret.id}/revoke`, {
        method: "POST",
        headers,
      });

      const proxyWithRevoked = await fetch(
        `${baseUrl}/api/v1/servers/${createdServer.server.id}/proxy-call`,
        {
          method: "POST",
          headers,
          body: JSON.stringify({
            toolName: "invoice_list",
            vaultSecretId: createdSecret.secret.id,
          }),
        },
      );
      assert.equal(proxyWithRevoked.status, 409);
    } finally {
      server.close();
      db.close();
    }
  });
});
