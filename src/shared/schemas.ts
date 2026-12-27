import { z } from "zod";

export const roleSchema = z.enum(["owner", "security_admin", "developer", "approver", "auditor"]);

export const policyActionSchema = z.enum(["ALLOW", "DENY", "REQUIRE_APPROVAL", "REDACT"]);

export const loginSchema = z.object({
  email: z.string().email().max(254),
  password: z.string().min(6).max(256),
  tenantSlug: z.string().min(2).max(64).optional(),
});

export const createMemberSchema = z.object({
  email: z.string().email().max(254),
  fullName: z.string().min(2).max(120),
  password: z.string().min(8).max(256),
  role: roleSchema,
});

export const updateMemberSchema = z.object({
  role: roleSchema.optional(),
  status: z.enum(["active", "disabled"]).optional(),
});

export const createApiKeySchema = z.object({
  name: z.string().min(2).max(80),
  role: roleSchema,
  scopes: z.array(z.string().min(1).max(64)).min(1).max(20),
  expiresInDays: z.number().int().min(1).max(365).optional(),
});

export const createServerSchema = z.object({
  name: z
    .string()
    .min(2)
    .max(64)
    .regex(/^[a-z0-9][a-z0-9_-]*$/, "Name must be lowercase slug (a-z, 0-9, -, _)"),
  transport: z.enum(["http", "stdio", "sandbox"]),
  endpoint: z.string().min(1).max(500),
  description: z.string().max(400).default(""),
  tools: z
    .array(
      z.object({
        name: z.string().min(1).max(80),
        description: z.string().max(300).default(""),
        riskLevel: z.enum(["low", "medium", "high", "critical"]).default("low"),
        baseRiskScore: z.number().int().min(0).max(100).default(15),
        estimatedCostUsd: z.number().min(0).max(10).default(0.002),
        inputSchema: z.record(z.string(), z.unknown()).default({ type: "object" }),
      }),
    )
    .default([]),
});

export const createAgentSchema = z.object({
  name: z
    .string()
    .min(2)
    .max(80)
    .regex(/^[a-z0-9][a-z0-9_-]*$/, "Name must be lowercase slug (a-z, 0-9, -, _)"),
  framework: z.string().min(2).max(64).default("mcp-client"),
  ownerEmail: z.string().email().max(254),
  roleScope: roleSchema.default("developer"),
  rateLimitRpm: z.number().int().min(1).max(10000).default(60),
});

export const argPatternSchema = z.object({
  field: z.string().min(1).max(120),
  operator: z.enum(["contains", "regex", "equals"]),
  value: z.string().min(1).max(200),
});

export const createPolicySchema = z.object({
  name: z.string().min(2).max(120),
  description: z.string().max(400).default(""),
  priority: z.number().int().min(1).max(10000).default(100),
  enabled: z.boolean().default(true),
  action: policyActionSchema,
  matchServerGlob: z.string().min(1).max(100).default("*"),
  matchToolGlob: z.string().min(1).max(100).default("*"),
  matchRole: roleSchema.nullable().default(null),
  minRiskScore: z.number().int().min(0).max(100).default(0),
  argPatterns: z.array(argPatternSchema).max(10).default([]),
});

export const updatePolicySchema = createPolicySchema.partial();

export const createVaultSecretSchema = z.object({
  name: z
    .string()
    .min(2)
    .max(80)
    .regex(/^[A-Z0-9_]+$/, "Secret name must be UPPER_SNAKE_CASE"),
  value: z.string().min(4).max(4096),
  targetServerId: z.string().uuid().nullable().optional(),
});

export const rotateVaultSecretSchema = z.object({
  value: z.string().min(4).max(4096),
});

export const approvalDecisionSchema = z.object({
  note: z.string().min(4).max(500),
});

export const createWebhookSchema = z.object({
  name: z.string().min(2).max(100),
  url: z
    .string()
    .url()
    .max(500)
    .refine((u) => u.startsWith("https://") || u.startsWith("http://"), {
      message: "Webhook URL must use http:// or https://",
    }),
  events: z
    .array(
      z.enum([
        "policy.denied",
        "approval.created",
        "approval.approved",
        "approval.rejected",
        "approval.executed",
        "agent.quarantined",
        "dlp.redacted",
      ]),
    )
    .min(1),
  signingSecret: z.string().min(16).max(256).optional(),
});

export const simulateInvocationSchema = z.object({
  agentName: z.string().min(1).max(80),
  serverName: z.string().min(1).max(80),
  toolName: z.string().min(1).max(100),
  arguments: z.record(z.string(), z.unknown()).default({}),
  dryRun: z.boolean().default(false),
});

export const jsonRpcRequestSchema = z.object({
  jsonrpc: z.literal("2.0"),
  id: z.union([z.string(), z.number(), z.null()]).optional(),
  method: z.string().min(1).max(120),
  params: z.record(z.string(), z.unknown()).optional(),
});

export const updateServerStatusSchema = z.object({
  status: z.enum(["active", "paused", "degraded"]),
});

export const proxyCallSchema = z.object({
  toolName: z.string().min(1).max(100),
  arguments: z.record(z.string(), z.unknown()).default({}),
  vaultSecretId: z.string().uuid().optional(),
  agentName: z.string().min(1).max(80).default("proxy-client"),
});
