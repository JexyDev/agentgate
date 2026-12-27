export type Role = "owner" | "security_admin" | "developer" | "approver" | "auditor";

export type PolicyAction = "ALLOW" | "DENY" | "REQUIRE_APPROVAL" | "REDACT";

export type TraceDecision =
  "ALLOW" | "DENY" | "REQUIRE_APPROVAL" | "REDACT" | "RATE_LIMITED" | "QUARANTINED";

export type ApprovalStatus = "pending" | "approved" | "rejected" | "executed" | "expired";

export type AgentStatus = "active" | "quarantined" | "retired";

export type ServerStatus = "active" | "paused" | "degraded";

export type ServerTransport = "http" | "stdio" | "sandbox";

export type WebhookDeliveryStatus = "delivered" | "retrying" | "dlq";

export interface TenantRecord {
  id: string;
  slug: string;
  name: string;
  plan: "community" | "pro" | "enterprise";
  rateLimitRpm: number;
  createdAt: string;
  updatedAt: string;
}

export interface UserRecord {
  id: string;
  tenantId: string;
  email: string;
  fullName: string;
  passwordHash: string;
  role: Role;
  status: "active" | "disabled";
  lastLoginAt: string | null;
  createdAt: string;
}

export interface PublicUser {
  id: string;
  tenantId: string;
  email: string;
  fullName: string;
  role: Role;
  status: "active" | "disabled";
  lastLoginAt: string | null;
  createdAt: string;
}

export interface ApiKeyRecord {
  id: string;
  tenantId: string;
  name: string;
  prefix: string;
  keyHash: string;
  scopes: string[];
  role: Role;
  createdBy: string | null;
  lastUsedAt: string | null;
  revokedAt: string | null;
  expiresAt: string | null;
  createdAt: string;
}

export interface McpToolDef {
  name: string;
  description: string;
  riskLevel: "low" | "medium" | "high" | "critical";
  baseRiskScore: number;
  estimatedCostUsd: number;
  inputSchema: Record<string, unknown>;
}

export interface McpServerRecord {
  id: string;
  tenantId: string;
  name: string;
  transport: ServerTransport;
  endpoint: string;
  description: string;
  status: ServerStatus;
  tools: McpToolDef[];
  lastHealthCheckAt: string | null;
  createdAt: string;
}

export interface AgentRecord {
  id: string;
  tenantId: string;
  name: string;
  framework: string;
  ownerEmail: string;
  roleScope: Role;
  status: AgentStatus;
  rateLimitRpm: number;
  totalCalls: number;
  blockedCalls: number;
  lastSeenAt: string | null;
  createdAt: string;
}

export interface ArgPattern {
  field: string;
  operator: "contains" | "regex" | "equals";
  value: string;
}

export interface PolicyRecord {
  id: string;
  tenantId: string;
  name: string;
  description: string;
  priority: number;
  enabled: boolean;
  action: PolicyAction;
  matchServerGlob: string;
  matchToolGlob: string;
  matchRole: Role | null;
  minRiskScore: number;
  argPatterns: ArgPattern[];
  hitCount: number;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface VaultSecretRecord {
  id: string;
  tenantId: string;
  name: string;
  targetServerId: string | null;
  maskedPreview: string;
  ciphertext: string;
  iv: string;
  authTag: string;
  version: number;
  status: "active" | "revoked";
  lastRotatedAt: string;
  createdBy: string;
  createdAt: string;
}

export interface PublicVaultSecret {
  id: string;
  tenantId: string;
  name: string;
  targetServerId: string | null;
  maskedPreview: string;
  version: number;
  status: "active" | "revoked";
  lastRotatedAt: string;
  createdBy: string;
  createdAt: string;
}

export interface DlpFinding {
  kind: string;
  path: string;
  severity: "medium" | "high" | "critical";
  preview: string;
}

export interface PipelineSpan {
  stage: string;
  status: "ok" | "warn" | "blocked";
  durationMs: number;
  detail: string;
}

export interface ToolTraceRecord {
  id: string;
  tenantId: string;
  traceId: string;
  spanId: string;
  agentId: string | null;
  agentName: string;
  serverId: string | null;
  serverName: string;
  toolName: string;
  decision: TraceDecision;
  riskScore: number;
  matchedPolicyId: string | null;
  matchedPolicyName: string | null;
  reason: string;
  dlpFindings: DlpFinding[];
  redactedArgs: Record<string, unknown>;
  redactedResult: Record<string, unknown> | null;
  pipelineSpans: PipelineSpan[];
  latencyMs: number;
  estimatedCostUsd: number;
  createdAt: string;
}

export interface ApprovalRecord {
  id: string;
  tenantId: string;
  traceId: string;
  agentId: string | null;
  agentName: string;
  serverName: string;
  toolName: string;
  riskScore: number;
  matchedPolicyName: string;
  reason: string;
  redactedArgs: Record<string, unknown>;
  status: ApprovalStatus;
  reviewerEmail: string | null;
  reviewNote: string | null;
  executionResult: Record<string, unknown> | null;
  expiresAt: string;
  reviewedAt: string | null;
  executedAt: string | null;
  createdAt: string;
}

export interface WebhookEndpointRecord {
  id: string;
  tenantId: string;
  name: string;
  url: string;
  events: string[];
  secretHash: string;
  signingKeyCiphertext: string;
  signingKeyIv: string;
  signingKeyTag: string;
  enabled: boolean;
  createdAt: string;
}

export interface PublicWebhookEndpoint {
  id: string;
  tenantId: string;
  name: string;
  url: string;
  events: string[];
  enabled: boolean;
  createdAt: string;
}

export interface WebhookDeliveryRecord {
  id: string;
  tenantId: string;
  endpointId: string;
  eventType: string;
  payload: Record<string, unknown>;
  signature: string;
  status: WebhookDeliveryStatus;
  attempts: number;
  lastStatusCode: number | null;
  lastError: string | null;
  nextRetryAt: string | null;
  deliveredAt: string | null;
  createdAt: string;
}

export interface AuditLogRecord {
  id: string;
  tenantId: string;
  seq: number;
  actorEmail: string;
  actorRole: string;
  action: string;
  resourceType: string;
  resourceId: string;
  summary: string;
  metadata: Record<string, unknown>;
  prevHash: string;
  entryHash: string;
  createdAt: string;
}

export interface AuthContext {
  tenantId: string;
  actorId: string;
  actorEmail: string;
  role: Role;
  authType: "session" | "api_key";
  scopes: string[];
}
