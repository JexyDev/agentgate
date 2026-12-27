import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { computeAuditHash, GENESIS_HASH, verifyAuditChain } from "../src/core/audit-chain.js";
import { computeDynamicRiskScore, evaluatePolicies, matchGlob } from "../src/core/policy-engine.js";
import { TokenBucketRateLimiter } from "../src/core/rate-limiter.js";
import { assertAgentTransition, assertApprovalTransition } from "../src/core/state-machine.js";
import type { AuditLogRecord, PolicyRecord } from "../src/shared/types.js";

function makePolicy(overrides: Partial<PolicyRecord>): PolicyRecord {
  return {
    id: "p1",
    tenantId: "t1",
    name: "Test Policy",
    description: "",
    priority: 100,
    enabled: true,
    action: "ALLOW",
    matchServerGlob: "*",
    matchToolGlob: "*",
    matchRole: null,
    minRiskScore: 0,
    argPatterns: [],
    hitCount: 0,
    createdBy: "admin@test",
    createdAt: "2026-12-27T00:00:00.000Z",
    updatedAt: "2026-12-27T00:00:00.000Z",
    ...overrides,
  };
}

describe("policy engine", () => {
  it("supports pipe-delimited globs and priority ordering", () => {
    assert.equal(matchGlob("*export*|*log*", "export_customer_rows"), true);
    assert.equal(matchGlob("*export*|*log*", "read_log_tail"), true);
    assert.equal(matchGlob("*export*|*log*", "invoice_list"), false);

    const policies = [
      makePolicy({ id: "allow", name: "Allow all", priority: 50, action: "ALLOW" }),
      makePolicy({
        id: "deny",
        name: "Deny drop",
        priority: 10,
        action: "DENY",
        argPatterns: [{ field: "query", operator: "contains", value: "drop table" }],
      }),
    ];
    const res = evaluatePolicies(policies, {
      serverName: "postgres-prod-mcp",
      toolName: "sql_execute_ddl",
      role: "developer",
      riskScore: 80,
      arguments: { query: "DROP TABLE users" },
    });
    assert.equal(res.action, "DENY");
    assert.equal(res.matchedPolicy?.id, "deny");
  });

  it("escalates unmatched high-risk calls to REQUIRE_APPROVAL", () => {
    const res = evaluatePolicies([], {
      serverName: "stripe-billing-mcp",
      toolName: "refund_payment",
      role: "developer",
      riskScore: 82,
      arguments: {},
    });
    assert.equal(res.action, "REQUIRE_APPROVAL");
  });

  it("raises dynamic risk score for destructive keywords and DLP hits", () => {
    const low = computeDynamicRiskScore(10, "pr_list", { repo: "a/b" }, 0, false);
    const high = computeDynamicRiskScore(
      30,
      "shell_exec",
      { command: "rm -rf /prod/data" },
      1,
      true,
    );
    assert.equal(low, 10);
    assert.equal(high, 100);
  });
});

describe("audit hash chain", () => {
  it("verifies intact chain and detects tampering and gaps", () => {
    const t = "2026-12-27T10:00:00.000Z";
    const e1Base = {
      tenantId: "t1",
      seq: 1,
      actorEmail: "a@test",
      actorRole: "owner",
      action: "init",
      resourceType: "tenant",
      resourceId: "t1",
      summary: "boot",
      metadata: {},
      prevHash: GENESIS_HASH,
      createdAt: t,
    };
    const e1: AuditLogRecord = { id: "1", ...e1Base, entryHash: computeAuditHash(e1Base) };

    const e2Base = {
      ...e1Base,
      seq: 2,
      action: "policy.created",
      summary: "added deny rule",
      prevHash: e1.entryHash,
    };
    const e2: AuditLogRecord = { id: "2", ...e2Base, entryHash: computeAuditHash(e2Base) };

    assert.equal(verifyAuditChain([e1, e2]).valid, true);

    const tampered = [e1, { ...e2, summary: "tampered!" }];
    const bad = verifyAuditChain(tampered);
    assert.equal(bad.valid, false);
    assert.equal(bad.brokenAtSeq, 2);

    const gap = verifyAuditChain([{ ...e2, seq: 3 }]);
    assert.equal(gap.valid, false);
    assert.equal(gap.brokenAtSeq, 3);
  });
});

describe("state machine & rate limiter", () => {
  it("enforces valid approval and agent lifecycle transitions", () => {
    assert.doesNotThrow(() => assertApprovalTransition("pending", "approved"));
    assert.doesNotThrow(() => assertApprovalTransition("approved", "executed"));
    assert.throws(() => assertApprovalTransition("rejected", "approved"));
    assert.throws(() => assertApprovalTransition("pending", "executed"));
    assert.doesNotThrow(() => assertAgentTransition("active", "quarantined"));
    assert.doesNotThrow(() => assertAgentTransition("quarantined", "active"));
    assert.throws(() => assertAgentTransition("retired", "active"));
  });

  it("enforces token-bucket RPM limits and refills over time", () => {
    const limiter = new TokenBucketRateLimiter();
    assert.equal(limiter.check("t1:a1", 2, 1000).allowed, true);
    assert.equal(limiter.check("t1:a1", 2, 1000).allowed, true);
    const blocked = limiter.check("t1:a1", 2, 1000);
    assert.equal(blocked.allowed, false);
    assert.ok(blocked.retryAfterSeconds >= 1);
    assert.equal(limiter.check("t1:a1", 2, 32_000).allowed, true);
  });
});
