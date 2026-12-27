import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { describe, it } from "node:test";
import { deriveVaultKey, encryptSecret, maskSecret } from "../src/core/crypto.js";
import {
  assertValidTenantUuid,
  withTenantTransaction,
  type PgClientLike,
  type PgPoolLike,
} from "../src/db/postgres-adapter.js";
import { forwardToHttpMcpServer } from "../src/mcp/http-proxy.js";
import type { VaultSecretRecord } from "../src/shared/types.js";

describe("HTTP MCP upstream proxy with Vault secret injection", () => {
  it("injects decrypted AES-256-GCM secret as Bearer token and retries transient 503", async () => {
    let seenAuth = "";
    let callCount = 0;

    const server = http.createServer(async (req, res) => {
      callCount += 1;
      seenAuth = req.headers.authorization ?? "";
      for await (const _chunk of req) {
        // consume request body
      }
      if (callCount === 1) {
        res.statusCode = 503;
        res.end("Service Unavailable");
        return;
      }
      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ jsonrpc: "2.0", id: "1", result: { ok: true } }));
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as AddressInfo).port;

    try {
      const key = deriveVaultKey(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      );
      const rawSecret = "upstream_live_token_secret_abc123";
      const enc = encryptSecret(rawSecret, key);
      const vaultSecret: VaultSecretRecord = {
        id: "sec-1",
        tenantId: "11111111-1111-4111-8111-111111111111",
        name: "UPSTREAM_MCP_TOKEN",
        targetServerId: null,
        maskedPreview: maskSecret(rawSecret),
        ciphertext: enc.ciphertext,
        iv: enc.iv,
        authTag: enc.authTag,
        version: 1,
        status: "active",
        lastRotatedAt: new Date().toISOString(),
        createdBy: "secadmin@acme.local",
        createdAt: new Date().toISOString(),
      };

      const outcome = await forwardToHttpMcpServer({
        endpoint: `http://127.0.0.1:${port}/mcp`,
        toolName: "invoice_list",
        args: { status: "open" },
        vaultSecret,
        vaultKey: key,
        allowPrivate: true,
        maxRetries: 2,
      });

      assert.equal(outcome.ok, true);
      assert.equal(outcome.attempts, 2);
      assert.equal(outcome.statusCode, 200);
      assert.equal(outcome.injectedSecretName, "UPSTREAM_MCP_TOKEN");
      assert.equal(seenAuth, `Bearer ${rawSecret}`);
      // Ensure plaintext secret is NEVER leaked in returned metadata.
      assert.ok(!JSON.stringify(outcome).includes(rawSecret));
    } finally {
      server.close();
    }
  });

  it("blocks private/loopback SSRF targets when allowPrivate is false", async () => {
    await assert.rejects(
      () =>
        forwardToHttpMcpServer({
          endpoint: "http://169.254.169.254/latest/meta-data/",
          toolName: "fetch",
          args: {},
          allowPrivate: false,
        }),
      /SSRF/,
    );
  });
});

describe("PostgreSQL 16 RLS transaction helper", () => {
  it("sets app.current_tenant_id locally and commits on success", async () => {
    const queries: Array<{ text: string; values?: unknown[] }> = [];
    let releasedWith: Error | boolean | undefined;

    const fakeClient: PgClientLike = {
      async query(text, values) {
        queries.push({ text, values });
        return { rows: [], rowCount: 0 };
      },
      release(err) {
        releasedWith = err;
      },
    };
    const fakePool: PgPoolLike = {
      async connect() {
        return fakeClient;
      },
    };

    const tenantId = "11111111-1111-4111-8111-111111111111";
    const out = await withTenantTransaction(fakePool, tenantId, async (client) => {
      await client.query("SELECT * FROM tool_traces");
      return "ok";
    });

    assert.equal(out, "ok");
    assert.equal(queries[0]?.text, "BEGIN");
    assert.ok(queries[1]?.text.includes("set_config('app.current_tenant_id'"));
    assert.deepEqual(queries[1]?.values, [tenantId]);
    assert.equal(queries[2]?.text, "SELECT * FROM tool_traces");
    assert.equal(queries[3]?.text, "COMMIT");
    assert.equal(releasedWith, false);
  });

  it("rolls back on error and rejects invalid tenant UUIDs", async () => {
    const queries: string[] = [];
    let releasedWith: Error | boolean | undefined;
    const fakePool: PgPoolLike = {
      async connect() {
        return {
          async query(text) {
            queries.push(text);
            return { rows: [], rowCount: 0 };
          },
          release(err) {
            releasedWith = err;
          },
        };
      },
    };

    assert.throws(() => assertValidTenantUuid("not-a-uuid"));
    await assert.rejects(
      () =>
        withTenantTransaction(fakePool, "11111111-1111-4111-8111-111111111111", async () => {
          throw new Error("boom");
        }),
      /boom/,
    );
    assert.deepEqual(queries, [
      "BEGIN",
      "SELECT set_config('app.current_tenant_id', $1, true)",
      "ROLLBACK",
    ]);
    assert.equal(releasedWith, true);
  });
});
