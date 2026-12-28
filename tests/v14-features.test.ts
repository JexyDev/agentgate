import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { describe, it } from "node:test";
import { createRequestHandler } from "../src/api/router.js";
import { scanAndRedact } from "../src/core/dlp.js";
import { TokenBucketRateLimiter } from "../src/core/rate-limiter.js";
import { openDatabase } from "../src/db/database.js";
import { AgentGateRepository } from "../src/db/repository.js";
import { DEMO_PASSWORD, seedTenantData } from "../src/db/seed.js";
import { McpGateway } from "../src/mcp/gateway.js";

describe("v1.4.0 production hardening & performance features", () => {
  it("detects unknown high-entropy tokens while ignoring UUIDs, hex digests, and URLs", () => {
    const unknownSecret = "xK9mP2qR7vL4wZ8nB3cT6yF1jH5sD0aE";
    const found = scanAndRedact({ payload: `token=${unknownSecret}` });
    assert.equal(
      found.findings.some((f) => f.kind === "high_entropy_secret"),
      true,
    );
    assert.equal(JSON.stringify(found.redacted).includes(unknownSecret), false);

    const benign = scanAndRedact({
      id: "11111111-1111-4111-8111-111111111111",
      sha256: "986e19663ff220bcdb0758b3d28c073fe744879b986e19663ff220bcdb0758b3",
      url: "https://github.com/JexyDev/agentgate/blob/main/docs/SAD.md",
    });
    assert.equal(benign.findings.length, 0);

    const urlQueryLeak = scanAndRedact({
      webhook: `https://example.com/callback?token=${unknownSecret}`,
    });
    assert.equal(
      urlQueryLeak.findings.some((f) => f.kind === "high_entropy_secret"),
      true,
    );
    assert.equal(JSON.stringify(urlQueryLeak.redacted).includes(unknownSecret), false);
  });

  it("returns isolated argPatterns clones from policy cache", () => {
    const db = openDatabase(":memory:");
    const repo = new AgentGateRepository(db);
    const { tenantId } = seedTenantData(
      repo,
      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      { includeDemoUsers: false },
    );
    try {
      const created = repo.createPolicy({
        tenantId,
        name: "Immutability test rule",
        description: "",
        priority: 10,
        enabled: true,
        action: "DENY",
        matchServerGlob: "*",
        matchToolGlob: "immutability_test",
        matchRole: null,
        minRiskScore: 0,
        argPatterns: [{ field: "target", operator: "contains", value: "prod" }],
        createdBy: "admin@acme.local",
      });
      const firstRead = repo.listPolicies(tenantId).find((p) => p.id === created.id);
      assert.ok(firstRead?.argPatterns[0]);
      firstRead.argPatterns[0].value = "MUTATED";
      firstRead.argPatterns.push({ field: "extra", operator: "equals", value: "bad" });

      const secondRead = repo.listPolicies(tenantId).find((p) => p.id === created.id);
      assert.equal(secondRead?.argPatterns.length, 1);
      assert.equal(secondRead?.argPatterns[0]?.value, "prod");
    } finally {
      db.close();
    }
  });

  it("invalidates per-tenant policy cache cleanly on create, update, and delete", () => {
    const db = openDatabase(":memory:");
    const repo = new AgentGateRepository(db);
    const { tenantId } = seedTenantData(
      repo,
      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      { includeDemoUsers: false },
    );
    try {
      const initial = repo.listPolicies(tenantId);
      const created = repo.createPolicy({
        tenantId,
        name: "Cache test rule",
        description: "",
        priority: 5,
        enabled: true,
        action: "DENY",
        matchServerGlob: "*",
        matchToolGlob: "cache_test",
        matchRole: null,
        minRiskScore: 0,
        argPatterns: [],
        createdBy: "admin@acme.local",
      });
      const afterCreate = repo.listPolicies(tenantId);
      assert.equal(afterCreate.length, initial.length + 1);

      repo.updatePolicy(tenantId, created.id, { enabled: false });
      const afterUpdate = repo.listPolicies(tenantId).find((p) => p.id === created.id);
      assert.equal(afterUpdate?.enabled, false);

      repo.deletePolicy(tenantId, created.id);
      const afterDelete = repo.listPolicies(tenantId);
      assert.equal(afterDelete.length, initial.length);
    } finally {
      db.close();
    }
  });

  it("replays identical responses when Idempotency-Key is reused on policy creation and approval", async () => {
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
      }),
    );
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    try {
      const login = (await (
        await fetch(`${baseUrl}/api/v1/auth/login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email: "owner@acme.local", password: DEMO_PASSWORD }),
        })
      ).json()) as { token: string };

      const policyHeaders = {
        Authorization: `Bearer ${login.token}`,
        "Content-Type": "application/json",
        "Idempotency-Key": "idem-policy-001",
      };
      const firstPolicy = await fetch(`${baseUrl}/api/v1/policies`, {
        method: "POST",
        headers: policyHeaders,
        body: JSON.stringify({ name: "Idempotent Rule", action: "DENY" }),
      });
      const firstJson = (await firstPolicy.json()) as { policy: { id: string } };
      const secondPolicy = await fetch(`${baseUrl}/api/v1/policies`, {
        method: "POST",
        headers: policyHeaders,
        body: JSON.stringify({ name: "Idempotent Rule", action: "DENY" }),
      });
      const secondJson = (await secondPolicy.json()) as { policy: { id: string } };

      assert.equal(firstPolicy.status, 201);
      assert.equal(secondPolicy.status, 201);
      assert.equal(secondPolicy.headers.get("x-idempotent-replay"), "true");
      assert.equal(firstJson.policy.id, secondJson.policy.id);

      // Idempotent approval retry returns 200 instead of 409 state conflict
      const approvalsList = (await (
        await fetch(`${baseUrl}/api/v1/approvals?status=pending`, {
          headers: { Authorization: `Bearer ${login.token}` },
        })
      ).json()) as { approvals: Array<{ id: string }> };
      const pendingId = approvalsList.approvals[0]?.id;
      assert.ok(pendingId);

      const appHeaders = {
        Authorization: `Bearer ${login.token}`,
        "Content-Type": "application/json",
        "Idempotency-Key": "idem-approve-001",
      };
      const firstApp = await fetch(`${baseUrl}/api/v1/approvals/${pendingId}/approve`, {
        method: "POST",
        headers: appHeaders,
        body: JSON.stringify({ note: "Approved via idempotency test." }),
      });
      const retryApp = await fetch(`${baseUrl}/api/v1/approvals/${pendingId}/approve`, {
        method: "POST",
        headers: appHeaders,
        body: JSON.stringify({ note: "Approved via idempotency test." }),
      });
      assert.equal(firstApp.status, 200);
      assert.equal(retryApp.status, 200);
      assert.equal(retryApp.headers.get("x-idempotent-replay"), "true");
    } finally {
      server.close();
      db.close();
    }
  });
});
