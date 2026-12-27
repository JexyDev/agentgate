import { parseArgs } from "node:util";
import { TokenBucketRateLimiter } from "../src/core/rate-limiter.js";
import { openDatabase } from "../src/db/database.js";
import { AgentGateRepository } from "../src/db/repository.js";
import { seedTenantData } from "../src/db/seed.js";
import { McpGateway } from "../src/mcp/gateway.js";

const { values } = parseArgs({
  options: {
    iterations: { type: "string", default: "500" },
  },
});

const iterations = Math.max(50, Number(values.iterations) || 500);
const db = openDatabase(":memory:");
const repo = new AgentGateRepository(db);
const { tenantId } = seedTenantData(
  repo,
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  { includeDemoUsers: false },
);
const gateway = new McpGateway(repo, new TokenBucketRateLimiter());

const samples: number[] = [];
const startAll = performance.now();

for (let i = 0; i < iterations; i += 1) {
  const t0 = performance.now();
  gateway.invoke({
    tenantId,
    agentName: "release-copilot",
    serverName: i % 5 === 0 ? "shell-runner-mcp" : "github-ops-mcp",
    toolName: i % 5 === 0 ? "shell_exec" : "pr_list",
    arguments:
      i % 5 === 0
        ? { command: "rm -rf /tmp/demo" }
        : { repo: "JexyDev/agentgate", token: "sk-abcdefghijklmno123456" },
    actorEmail: "bench@agentgate.local",
    actorRole: "developer",
    dryRun: true,
  });
  samples.push(performance.now() - t0);
}

const totalMs = performance.now() - startAll;
samples.sort((a, b) => a - b);
const p50 = samples[Math.floor(samples.length * 0.5)] ?? 0;
const p95 = samples[Math.floor(samples.length * 0.95)] ?? 0;
const p99 = samples[Math.floor(samples.length * 0.99)] ?? 0;
const throughput = (iterations / totalMs) * 1000;

console.log("=== AgentGate 5-Stage Policy Pipeline Benchmark (in-memory SQLite, dryRun) ===");
console.log(`Iterations : ${iterations}`);
console.log(`Total time : ${totalMs.toFixed(2)} ms`);
console.log(`Throughput : ${throughput.toFixed(0)} invocations/sec`);
console.log(`p50        : ${p50.toFixed(3)} ms`);
console.log(`p95        : ${p95.toFixed(3)} ms`);
console.log(`p99        : ${p99.toFixed(3)} ms`);

db.close();
