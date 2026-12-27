import {
  deriveVaultKey,
  encryptSecret,
  hashPassword,
  maskSecret,
  sha256Hex,
} from "../core/crypto.js";
import { AgentGateRepository } from "./repository.js";
import type { McpToolDef } from "../shared/types.js";

export const SANDBOX_SERVERS: Array<{
  name: string;
  transport: "sandbox" | "http" | "stdio";
  endpoint: string;
  description: string;
  tools: McpToolDef[];
}> = [
  {
    name: "postgres-prod-mcp",
    transport: "sandbox",
    endpoint: "sandbox://postgres-prod-mcp",
    description: "Database query & schema inspection MCP server (sandbox simulator).",
    tools: [
      {
        name: "sql_query_readonly",
        description: "Execute read-only analytical SELECT queries.",
        riskLevel: "low",
        baseRiskScore: 18,
        estimatedCostUsd: 0.002,
        inputSchema: {
          type: "object",
          properties: { query: { type: "string" } },
          required: ["query"],
        },
      },
      {
        name: "sql_execute_ddl",
        description: "Execute schema or destructive SQL statements (DROP/TRUNCATE/ALTER).",
        riskLevel: "critical",
        baseRiskScore: 82,
        estimatedCostUsd: 0.005,
        inputSchema: {
          type: "object",
          properties: { query: { type: "string" } },
          required: ["query"],
        },
      },
      {
        name: "export_customer_rows",
        description: "Export rows from customer tables (subject to DLP scanning).",
        riskLevel: "high",
        baseRiskScore: 60,
        estimatedCostUsd: 0.004,
        inputSchema: {
          type: "object",
          properties: { table: { type: "string" }, limit: { type: "number" } },
        },
      },
    ],
  },
  {
    name: "stripe-billing-mcp",
    transport: "sandbox",
    endpoint: "sandbox://stripe-billing-mcp",
    description: "Payment & invoice operations MCP server (sandbox simulator).",
    tools: [
      {
        name: "invoice_list",
        description: "List tenant invoices with status filters.",
        riskLevel: "low",
        baseRiskScore: 12,
        estimatedCostUsd: 0.001,
        inputSchema: { type: "object", properties: { status: { type: "string" } } },
      },
      {
        name: "refund_payment",
        description: "Issue customer refund against a captured charge.",
        riskLevel: "high",
        baseRiskScore: 76,
        estimatedCostUsd: 0.006,
        inputSchema: {
          type: "object",
          properties: {
            chargeId: { type: "string" },
            amountUsd: { type: "number" },
            reason: { type: "string" },
          },
          required: ["chargeId", "amountUsd"],
        },
      },
    ],
  },
  {
    name: "github-ops-mcp",
    transport: "sandbox",
    endpoint: "sandbox://github-ops-mcp",
    description: "Repository automation & release MCP server (sandbox simulator).",
    tools: [
      {
        name: "pr_list",
        description: "List open pull requests and CI check statuses.",
        riskLevel: "low",
        baseRiskScore: 10,
        estimatedCostUsd: 0.0015,
        inputSchema: { type: "object", properties: { repo: { type: "string" } } },
      },
      {
        name: "secret_write",
        description: "Write or overwrite repository/production secrets.",
        riskLevel: "critical",
        baseRiskScore: 88,
        estimatedCostUsd: 0.003,
        inputSchema: {
          type: "object",
          properties: {
            repo: { type: "string" },
            key: { type: "string" },
            value: { type: "string" },
          },
        },
      },
    ],
  },
  {
    name: "shell-runner-mcp",
    transport: "stdio",
    endpoint: "stdio://agentgate-sandbox-shell",
    description: "Command runner guarded by strict DENY & HITL policies.",
    tools: [
      {
        name: "shell_exec",
        description: "Execute shell command inside isolated container.",
        riskLevel: "critical",
        baseRiskScore: 85,
        estimatedCostUsd: 0.004,
        inputSchema: {
          type: "object",
          properties: { command: { type: "string" } },
          required: ["command"],
        },
      },
      {
        name: "read_log_tail",
        description: "Read latest application logs (redacted via DLP).",
        riskLevel: "low",
        baseRiskScore: 15,
        estimatedCostUsd: 0.001,
        inputSchema: {
          type: "object",
          properties: { service: { type: "string" }, lines: { type: "number" } },
        },
      },
    ],
  },
];

export const DEMO_USERS = [
  { email: "owner@acme.local", fullName: "Nadia Pratama", role: "owner" as const },
  { email: "secadmin@acme.local", fullName: "Budi Santoso", role: "security_admin" as const },
  { email: "dev@acme.local", fullName: "Raka Wijaya", role: "developer" as const },
  { email: "approver@acme.local", fullName: "Sinta Kusuma", role: "approver" as const },
  { email: "auditor@acme.local", fullName: "Dimas Saputra", role: "auditor" as const },
];

export const DEMO_PASSWORD = "AgentGate!Demo2026";

export function seedTenantData(
  repo: AgentGateRepository,
  vaultKeyRaw: string,
  options: { includeDemoUsers?: boolean } = {},
): { tenantId: string } {
  const existing = repo.getTenantBySlug("acme-cloud");
  if (existing) {
    return { tenantId: existing.id };
  }

  const tenant = repo.insertTenant({
    id: "11111111-1111-4111-8111-111111111111",
    slug: "acme-cloud",
    name: "Acme Cloud Engineering",
    plan: "enterprise",
    rateLimitRpm: 240,
  });

  // Second isolated tenant for multi-tenant verification demos
  repo.insertTenant({
    id: "22222222-2222-4222-8222-222222222222",
    slug: "nusa-fintech",
    name: "Nusa Fintech Labs",
    plan: "pro",
    rateLimitRpm: 120,
  });

  if (options.includeDemoUsers !== false) {
    const pwHash = hashPassword(DEMO_PASSWORD);
    for (const u of DEMO_USERS) {
      repo.createUser({
        tenantId: tenant.id,
        email: u.email,
        fullName: u.fullName,
        passwordHash: pwHash,
        role: u.role,
      });
    }
    repo.createUser({
      tenantId: "22222222-2222-4222-8222-222222222222",
      email: "owner@nusa.local",
      fullName: "Dewi Lestari",
      passwordHash: pwHash,
      role: "owner",
    });
  }

  const createdServers = SANDBOX_SERVERS.map((s) =>
    repo.createServer({
      tenantId: tenant.id,
      ...s,
    }),
  );

  const codexAgent = repo.createAgent({
    tenantId: tenant.id,
    name: "release-copilot",
    framework: "Claude Code / MCP",
    ownerEmail: "dev@acme.local",
    roleScope: "developer",
    rateLimitRpm: 90,
  });
  const finAgent = repo.createAgent({
    tenantId: tenant.id,
    name: "billing-triage-bot",
    framework: "LangGraph",
    ownerEmail: "owner@acme.local",
    roleScope: "developer",
    rateLimitRpm: 60,
  });
  const rogueAgent = repo.createAgent({
    tenantId: tenant.id,
    name: "legacy-scraper-agent",
    framework: "AutoGen",
    ownerEmail: "dev@acme.local",
    roleScope: "developer",
    rateLimitRpm: 20,
  });
  repo.setAgentStatus(tenant.id, rogueAgent.id, "quarantined");

  const pDenyDrop = repo.createPolicy({
    tenantId: tenant.id,
    name: "Block Destructive Shell & Drop Table",
    description:
      "Hard-deny commands containing DROP TABLE, TRUNCATE, rm -rf, or curl pipe to shell.",
    priority: 10,
    enabled: true,
    action: "DENY",
    matchServerGlob: "*",
    matchToolGlob: "*",
    matchRole: null,
    minRiskScore: 0,
    argPatterns: [
      { field: "*", operator: "regex", value: "(drop\\s+table|rm\\s+-rf|curl\\s+.*\\|\\s*sh)" },
    ],
    createdBy: "secadmin@acme.local",
  });

  const pApproval = repo.createPolicy({
    tenantId: tenant.id,
    name: "HITL Gate for High-Risk Mutations",
    description: "Escalate refunds, secret writes, DDL, and high-risk actions to human approval.",
    priority: 20,
    enabled: true,
    action: "REQUIRE_APPROVAL",
    matchServerGlob: "*",
    matchToolGlob: "*",
    matchRole: null,
    minRiskScore: 70,
    argPatterns: [],
    createdBy: "secadmin@acme.local",
  });

  const pRedact = repo.createPolicy({
    tenantId: tenant.id,
    name: "DLP Redaction on Customer Exports",
    description: "Scan and redact PII/secrets before forwarding export or log-tail results.",
    priority: 30,
    enabled: true,
    action: "REDACT",
    matchServerGlob: "*",
    matchToolGlob: "*export*|*log*",
    matchRole: null,
    minRiskScore: 0,
    argPatterns: [],
    createdBy: "secadmin@acme.local",
  });

  const pAllowRead = repo.createPolicy({
    tenantId: tenant.id,
    name: "Allow Low-Risk Read Operations",
    description: "Fast-path read-only queries, invoice lists, and PR status checks.",
    priority: 50,
    enabled: true,
    action: "ALLOW",
    matchServerGlob: "*",
    matchToolGlob: "*list*|*readonly*|*tail*",
    matchRole: null,
    minRiskScore: 0,
    argPatterns: [],
    createdBy: "owner@acme.local",
  });

  // Seed encrypted vault secrets (synthetic demo placeholders only)
  const keyBuf = deriveVaultKey(vaultKeyRaw);
  const demoSecrets = [
    {
      name: "STRIPE_SANDBOX_KEY",
      val: "sk_test_demo_0000000000000000000000",
      serverId: createdServers[1]?.id ?? null,
    },
    {
      name: "POSTGRES_RO_DSN",
      val: "postgres://ro_demo:sandbox_only@db.internal:5432/analytics",
      serverId: createdServers[0]?.id ?? null,
    },
    {
      name: "GITHUB_APP_BOT_TOKEN",
      val: "ghs_demo_token_placeholder_0000000000",
      serverId: createdServers[2]?.id ?? null,
    },
  ];
  for (const s of demoSecrets) {
    const enc = encryptSecret(s.val, keyBuf);
    repo.createVaultSecret({
      tenantId: tenant.id,
      name: s.name,
      targetServerId: s.serverId,
      maskedPreview: maskSecret(s.val),
      ciphertext: enc.ciphertext,
      iv: enc.iv,
      authTag: enc.authTag,
      createdBy: "secadmin@acme.local",
    });
  }

  // Seed realistic webhook endpoint (disabled/demo destination)
  const whSecret = "whsec_demo_agentgate_signing_key_2026";
  const whEnc = encryptSecret(whSecret, keyBuf);
  const wh = repo.createWebhookEndpoint({
    tenantId: tenant.id,
    name: "SOC Slack Alert Bridge",
    url: "https://hooks.example.com/agentgate/soc-alerts",
    events: ["policy.denied", "approval.created", "agent.quarantined"],
    secretHash: sha256Hex(whSecret),
    signingKeyCiphertext: whEnc.ciphertext,
    signingKeyIv: whEnc.iv,
    signingKeyTag: whEnc.authTag,
  });

  repo.insertWebhookDelivery({
    tenantId: tenant.id,
    endpointId: wh.id,
    eventType: "policy.denied",
    payload: { tool: "shell_exec", agent: "release-copilot", riskScore: 95 },
    signature: "t=1798377000,v1=demo_signed_digest",
    status: "dlq",
    attempts: 3,
    lastStatusCode: 503,
    lastError: "Upstream alert receiver temporarily unavailable (sandbox seed)",
    nextRetryAt: null,
    deliveredAt: null,
  });

  // Seed historical traces spread across past 20 hours
  const now = Date.now();
  const sampleTraces = [
    {
      hoursAgo: 18,
      agent: codexAgent,
      server: createdServers[2]!,
      tool: "pr_list",
      decision: "ALLOW" as const,
      risk: 10,
      policy: pAllowRead,
      reason: `Matched policy "${pAllowRead.name}" (priority 50) -> ALLOW`,
      args: { repo: "JexyDev/agentgate" },
      result: { openPrs: 2, ciPassing: true },
      dlp: [],
      latencyMs: 14.2,
      cost: 0.0015,
    },
    {
      hoursAgo: 14,
      agent: finAgent,
      server: createdServers[1]!,
      tool: "invoice_list",
      decision: "ALLOW" as const,
      risk: 12,
      policy: pAllowRead,
      reason: `Matched policy "${pAllowRead.name}" (priority 50) -> ALLOW`,
      args: { status: "open" },
      result: { count: 7 },
      dlp: [],
      latencyMs: 19.6,
      cost: 0.001,
    },
    {
      hoursAgo: 11,
      agent: codexAgent,
      server: createdServers[0]!,
      tool: "sql_query_readonly",
      decision: "ALLOW" as const,
      risk: 18,
      policy: pAllowRead,
      reason: `Matched policy "${pAllowRead.name}" (priority 50) -> ALLOW`,
      args: { query: "SELECT count(*) FROM subscriptions WHERE active = true" },
      result: { rows: [{ count: 1482 }] },
      dlp: [],
      latencyMs: 22.8,
      cost: 0.002,
    },
    {
      hoursAgo: 8,
      agent: finAgent,
      server: createdServers[0]!,
      tool: "export_customer_rows",
      decision: "REDACT" as const,
      risk: 70,
      policy: pRedact,
      reason: "DLP scanner redacted sensitive credentials before forwarding",
      args: { table: "billing_logs", note: "token=[REDACTED:OPENAI_API_KEY]" },
      result: { exportedRows: 42, redactedFields: 1 },
      dlp: [
        { kind: "openai_api_key", path: "note", severity: "critical" as const, preview: "sk-…ab" },
      ],
      latencyMs: 31.5,
      cost: 0.004,
    },
    {
      hoursAgo: 5,
      agent: codexAgent,
      server: createdServers[3]!,
      tool: "shell_exec",
      decision: "DENY" as const,
      risk: 100,
      policy: pDenyDrop,
      reason: `Matched policy "${pDenyDrop.name}" (priority 10) -> DENY`,
      args: { command: "rm -rf /var/lib/postgresql/data" },
      result: null,
      dlp: [],
      latencyMs: 4.1,
      cost: 0,
    },
    {
      hoursAgo: 2,
      agent: finAgent,
      server: createdServers[1]!,
      tool: "refund_payment",
      decision: "REQUIRE_APPROVAL" as const,
      risk: 76,
      policy: pApproval,
      reason: `Matched policy "${pApproval.name}" (priority 20) -> REQUIRE_APPROVAL`,
      args: { chargeId: "ch_sandbox_9914", amountUsd: 420, reason: "Duplicate invoice" },
      result: null,
      dlp: [],
      latencyMs: 6.4,
      cost: 0.006,
    },
    {
      hoursAgo: 1,
      agent: rogueAgent,
      server: createdServers[0]!,
      tool: "sql_execute_ddl",
      decision: "QUARANTINED" as const,
      risk: 95,
      policy: null,
      reason: "Agent is quarantined by security policy and barred from invoking MCP tools",
      args: { query: "DROP TABLE audit_logs" },
      result: null,
      dlp: [],
      latencyMs: 1.8,
      cost: 0,
    },
  ];

  for (const s of sampleTraces) {
    const traceId = `tr_${s.hoursAgo.toString().padStart(2, "0")}_${s.tool.slice(0, 8)}`;
    repo.insertTrace({
      tenantId: tenant.id,
      traceId,
      spanId: `sp_${s.hoursAgo}01`,
      agentId: s.agent.id,
      agentName: s.agent.name,
      serverId: s.server.id,
      serverName: s.server.name,
      toolName: s.tool,
      decision: s.decision,
      riskScore: s.risk,
      matchedPolicyId: s.policy?.id ?? null,
      matchedPolicyName: s.policy?.name ?? null,
      reason: s.reason,
      dlpFindings: s.dlp,
      redactedArgs: s.args,
      redactedResult: s.result,
      pipelineSpans: [
        {
          stage: "identity_and_tenant",
          status: s.decision === "QUARANTINED" ? "blocked" : "ok",
          durationMs: 0.6,
          detail: `agent=${s.agent.name}`,
        },
        { stage: "rate_limiter", status: "ok", durationMs: 0.3, detail: "within RPM budget" },
        {
          stage: "dlp_scanner",
          status: s.dlp.length > 0 ? "warn" : "ok",
          durationMs: 1.4,
          detail: `${s.dlp.length} finding(s)`,
        },
        {
          stage: "policy_engine",
          status:
            s.decision === "DENY" || s.decision === "QUARANTINED"
              ? "blocked"
              : s.decision === "REQUIRE_APPROVAL"
                ? "warn"
                : "ok",
          durationMs: 0.9,
          detail: s.policy?.name ?? "default safeguard",
        },
        {
          stage: "upstream_execution",
          status: s.result ? "ok" : "blocked",
          durationMs: Math.max(0.5, Number((s.latencyMs - 3.2).toFixed(2))),
          detail: s.result ? "sandbox executed" : "halted before upstream",
        },
      ],
      latencyMs: s.latencyMs,
      estimatedCostUsd: s.cost,
      createdAt: new Date(now - s.hoursAgo * 3600_000).toISOString(),
    });
    const blocked = s.decision === "DENY" || s.decision === "QUARANTINED";
    repo.recordAgentCall(tenant.id, s.agent.id, blocked);
    if (s.policy) {
      repo.incrementPolicyHit(tenant.id, s.policy.id);
    }
  }

  // Seed 2 pending HITL approvals
  repo.createApproval({
    tenantId: tenant.id,
    traceId: "tr_02_refund_p",
    agentId: finAgent.id,
    agentName: finAgent.name,
    serverName: "stripe-billing-mcp",
    toolName: "refund_payment",
    riskScore: 76,
    matchedPolicyName: pApproval.name,
    reason: "Refund above risk threshold (76 >= 70) requires approver sign-off.",
    redactedArgs: { chargeId: "ch_sandbox_9914", amountUsd: 420, reason: "Duplicate invoice" },
    expiresAt: new Date(now + 24 * 3600_000).toISOString(),
  });

  repo.createApproval({
    tenantId: tenant.id,
    traceId: "tr_01_secret_w",
    agentId: codexAgent.id,
    agentName: codexAgent.name,
    serverName: "github-ops-mcp",
    toolName: "secret_write",
    riskScore: 88,
    matchedPolicyName: pApproval.name,
    reason: "Writing repository secret requires human-in-the-loop verification.",
    redactedArgs: {
      repo: "acme/payments-service",
      key: "WEBHOOK_SIGNING_SECRET",
      value: "[REDACTED:SENSITIVE_FIELD]",
    },
    expiresAt: new Date(now + 12 * 3600_000).toISOString(),
  });

  // Seed initial hash-chain audit entries
  repo.appendAudit({
    tenantId: tenant.id,
    actorEmail: "system@agentgate.local",
    actorRole: "owner",
    action: "tenant.bootstrap",
    resourceType: "tenant",
    resourceId: tenant.id,
    summary: "Initialized Acme Cloud Engineering workspace and baseline policies",
    metadata: { servers: createdServers.length, policies: 4 },
  });
  repo.appendAudit({
    tenantId: tenant.id,
    actorEmail: "secadmin@acme.local",
    actorRole: "security_admin",
    action: "agent.quarantined",
    resourceType: "agent",
    resourceId: rogueAgent.id,
    summary: `Quarantined ${rogueAgent.name} after destructive DDL attempt`,
    metadata: { tool: "sql_execute_ddl" },
  });
  repo.appendAudit({
    tenantId: tenant.id,
    actorEmail: "secadmin@acme.local",
    actorRole: "security_admin",
    action: "vault.secret.created",
    resourceType: "vault_secret",
    resourceId: "STRIPE_SANDBOX_KEY",
    summary: "Encrypted STRIPE_SANDBOX_KEY with AES-256-GCM",
    metadata: { version: 1 },
  });

  return { tenantId: tenant.id };
}
