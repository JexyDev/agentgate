import crypto from "node:crypto";
import http from "node:http";
import path from "node:path";
import { createRequestHandler } from "./api/router.js";
import { TokenBucketRateLimiter } from "./core/rate-limiter.js";
import { openDatabase } from "./db/database.js";
import { AgentGateRepository } from "./db/repository.js";
import { seedTenantData } from "./db/seed.js";
import { McpGateway } from "./mcp/gateway.js";

const isProd = process.env.NODE_ENV === "production";
const rawPort = process.env.PORT ?? "3400";
const port = Number(rawPort);
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  throw new Error(`Invalid PORT value "${rawPort}". Expected integer between 1 and 65535.`);
}
const host = process.env.HOST ?? "127.0.0.1";
const dbPath = process.env.AGENTGATE_DB_PATH ?? "./data/agentgate.db";
const seedDemo = process.env.AGENTGATE_SEED_DEMO
  ? process.env.AGENTGATE_SEED_DEMO === "true"
  : !isProd;

const sessionSecret =
  process.env.AGENTGATE_SESSION_SECRET ??
  (isProd
    ? (() => {
        throw new Error("AGENTGATE_SESSION_SECRET is required in production.");
      })()
    : crypto.randomBytes(32).toString("hex"));

const vaultKeyRaw =
  process.env.AGENTGATE_VAULT_KEY ??
  (isProd
    ? (() => {
        throw new Error("AGENTGATE_VAULT_KEY is required in production.");
      })()
    : crypto.randomBytes(32).toString("hex"));

const allowedOrigins = (
  process.env.AGENTGATE_CORS_ORIGINS ?? "http://localhost:5173,http://127.0.0.1:5173"
)
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

const db = openDatabase(dbPath);
const repo = new AgentGateRepository(db);
seedTenantData(repo, vaultKeyRaw, { includeDemoUsers: seedDemo });
const gateway = new McpGateway(repo, new TokenBucketRateLimiter());

const staticDir = path.resolve(process.cwd(), "dist-web");
const handler = createRequestHandler({
  repo,
  gateway,
  sessionSecret,
  vaultKeyRaw,
  allowedOrigins,
  staticDir,
  seedDemo,
});

const server = http.createServer(handler);

server.listen(port, host, () => {
  console.log(`AgentGate listening on http://${host}:${port} (demoSeed=${seedDemo})`);
});

function shutdown(signal: string): void {
  console.log(`Received ${signal}; shutting down gracefully...`);
  server.close(() => {
    db.close();
    process.exit(0);
  });
}

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
