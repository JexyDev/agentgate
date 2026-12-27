#!/usr/bin/env node
import crypto from "node:crypto";
import readline from "node:readline";
import { TokenBucketRateLimiter } from "../core/rate-limiter.js";
import { openDatabase } from "../db/database.js";
import { AgentGateRepository } from "../db/repository.js";
import { seedTenantData } from "../db/seed.js";
import { jsonRpcRequestSchema } from "../shared/schemas.js";
import { McpGateway } from "./gateway.js";

const isProd = process.env.NODE_ENV === "production";
const dbPath = process.env.AGENTGATE_DB_PATH ?? "./data/agentgate.db";
const vaultKey =
  process.env.AGENTGATE_VAULT_KEY ??
  (isProd
    ? (() => {
        throw new Error("AGENTGATE_VAULT_KEY is required in production.");
      })()
    : crypto.randomBytes(32).toString("hex"));

const db = openDatabase(dbPath);
const repo = new AgentGateRepository(db);
const { tenantId } = seedTenantData(repo, vaultKey, {
  includeDemoUsers: process.env.AGENTGATE_SEED_DEMO !== "false",
});
const gateway = new McpGateway(repo, new TokenBucketRateLimiter());

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  try {
    const raw = JSON.parse(trimmed) as unknown;
    const parsed = jsonRpcRequestSchema.safeParse(raw);
    if (!parsed.success) {
      process.stdout.write(
        `${JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: "Invalid JSON-RPC request" },
        })}\n`,
      );
      return;
    }
    const resp = gateway.handleJsonRpc(tenantId, "stdio@local", "developer", parsed.data);
    process.stdout.write(`${JSON.stringify(resp)}\n`);
  } catch {
    process.stdout.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error" },
      })}\n`,
    );
  }
});
