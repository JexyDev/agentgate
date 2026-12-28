import type { DatabaseSync } from "node:sqlite";
import type {
  AgentRecord,
  AgentStatus,
  ApiKeyRecord,
  ApprovalRecord,
  ApprovalStatus,
  ArgPattern,
  AuditLogRecord,
  McpServerRecord,
  McpToolDef,
  PolicyAction,
  PolicyRecord,
  PublicUser,
  PublicVaultSecret,
  PublicWebhookEndpoint,
  Role,
  TenantRecord,
  ToolTraceRecord,
  TraceDecision,
  UserRecord,
  VaultSecretRecord,
  WebhookDeliveryRecord,
  WebhookEndpointRecord,
} from "../shared/types.js";
import { GovernanceRepository } from "./repos/governance-repo.js";
import { ObservabilityRepository } from "./repos/observability-repo.js";
import { RegistryRepository } from "./repos/registry-repo.js";

/**
 * Cohesive facade over focused domain repositories:
 * - GovernanceRepository (tenants, users, API keys, cached policies)
 * - RegistryRepository (MCP servers, agents, encrypted vault secrets)
 * - ObservabilityRepository (traces, HITL approvals, webhooks, hash-chain audit)
 */
export class AgentGateRepository {
  private readonly governance: GovernanceRepository;
  private readonly registry: RegistryRepository;
  private readonly observability: ObservabilityRepository;

  constructor(private readonly db: DatabaseSync) {
    this.governance = new GovernanceRepository(db);
    this.registry = new RegistryRepository(db);
    this.observability = new ObservabilityRepository(db);
  }

  // --- Idempotency Keys ---
  getIdempotentResponse(
    tenantId: string,
    key: string,
    endpoint: string,
  ): { statusCode: number; body: Record<string, unknown> } | null {
    const row = this.db
      .prepare(
        "SELECT status_code, response_json FROM idempotency_keys WHERE tenant_id = ? AND idem_key = ? AND endpoint = ?",
      )
      .get(tenantId, key, endpoint) as { status_code: number; response_json: string } | undefined;
    if (!row) return null;
    try {
      return {
        statusCode: Number(row.status_code),
        body: JSON.parse(row.response_json) as Record<string, unknown>,
      };
    } catch {
      return null;
    }
  }

  saveIdempotentResponse(
    tenantId: string,
    key: string,
    endpoint: string,
    statusCode: number,
    body: unknown,
  ): void {
    this.db
      .prepare(
        `INSERT OR IGNORE INTO idempotency_keys (tenant_id, idem_key, endpoint, status_code, response_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(tenantId, key, endpoint, statusCode, JSON.stringify(body), new Date().toISOString());
  }

  // --- Tenants ---
  getTenantById(id: string): TenantRecord | null {
    return this.governance.getTenantById(id);
  }
  getTenantBySlug(slug: string): TenantRecord | null {
    return this.governance.getTenantBySlug(slug);
  }
  listTenants(): TenantRecord[] {
    return this.governance.listTenants();
  }
  insertTenant(input: Omit<TenantRecord, "createdAt" | "updatedAt">): TenantRecord {
    return this.governance.insertTenant(input);
  }

  // --- Users ---
  findUserByEmail(email: string, tenantId?: string): UserRecord | null {
    return this.governance.findUserByEmail(email, tenantId);
  }
  getUserById(tenantId: string, id: string): UserRecord | null {
    return this.governance.getUserById(tenantId, id);
  }
  listMembers(tenantId: string): PublicUser[] {
    return this.governance.listMembers(tenantId);
  }
  createUser(input: {
    id?: string;
    tenantId: string;
    email: string;
    fullName: string;
    passwordHash: string;
    role: Role;
  }): PublicUser {
    return this.governance.createUser(input);
  }
  updateUserLogin(userId: string): void {
    this.governance.updateUserLogin(userId);
  }
  updateMember(
    tenantId: string,
    userId: string,
    patch: { role?: Role; status?: "active" | "disabled" },
  ): PublicUser | null {
    return this.governance.updateMember(tenantId, userId, patch);
  }

  // --- API Keys ---
  createApiKey(input: {
    tenantId: string;
    name: string;
    prefix: string;
    keyHash: string;
    scopes: string[];
    role: Role;
    createdBy: string | null;
    expiresAt: string | null;
  }): ApiKeyRecord {
    return this.governance.createApiKey(input);
  }
  findApiKeyByHash(keyHash: string): ApiKeyRecord | null {
    return this.governance.findApiKeyByHash(keyHash);
  }
  touchApiKey(keyId: string): void {
    this.governance.touchApiKey(keyId);
  }
  listApiKeys(tenantId: string): Omit<ApiKeyRecord, "keyHash">[] {
    return this.governance.listApiKeys(tenantId);
  }
  revokeApiKey(tenantId: string, keyId: string): boolean {
    return this.governance.revokeApiKey(tenantId, keyId);
  }

  // --- Policies ---
  listPolicies(tenantId: string): PolicyRecord[] {
    return this.governance.listPolicies(tenantId);
  }
  getPolicyById(tenantId: string, id: string): PolicyRecord | null {
    return this.governance.getPolicyById(tenantId, id);
  }
  createPolicy(input: {
    id?: string;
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
    createdBy: string;
  }): PolicyRecord {
    return this.governance.createPolicy(input);
  }
  updatePolicy(
    tenantId: string,
    id: string,
    patch: Partial<
      Pick<
        PolicyRecord,
        | "name"
        | "description"
        | "priority"
        | "enabled"
        | "action"
        | "matchServerGlob"
        | "matchToolGlob"
        | "matchRole"
        | "minRiskScore"
        | "argPatterns"
      >
    >,
  ): PolicyRecord | null {
    return this.governance.updatePolicy(tenantId, id, patch);
  }
  deletePolicy(tenantId: string, id: string): boolean {
    return this.governance.deletePolicy(tenantId, id);
  }
  incrementPolicyHit(tenantId: string, id: string): void {
    this.governance.incrementPolicyHit(tenantId, id);
  }

  // --- MCP Servers ---
  listServers(tenantId: string): McpServerRecord[] {
    return this.registry.listServers(tenantId);
  }
  getServerByName(tenantId: string, name: string): McpServerRecord | null {
    return this.registry.getServerByName(tenantId, name);
  }
  getServerById(tenantId: string, id: string): McpServerRecord | null {
    return this.registry.getServerById(tenantId, id);
  }
  createServer(input: {
    id?: string;
    tenantId: string;
    name: string;
    transport: "http" | "stdio" | "sandbox";
    endpoint: string;
    description: string;
    tools: McpToolDef[];
  }): McpServerRecord {
    return this.registry.createServer(input);
  }
  setServerStatus(
    tenantId: string,
    id: string,
    status: "active" | "paused" | "degraded",
  ): McpServerRecord | null {
    return this.registry.setServerStatus(tenantId, id, status);
  }

  // --- Agents ---
  listAgents(tenantId: string): AgentRecord[] {
    return this.registry.listAgents(tenantId);
  }
  getAgentByName(tenantId: string, name: string): AgentRecord | null {
    return this.registry.getAgentByName(tenantId, name);
  }
  getAgentById(tenantId: string, id: string): AgentRecord | null {
    return this.registry.getAgentById(tenantId, id);
  }
  createAgent(input: {
    id?: string;
    tenantId: string;
    name: string;
    framework: string;
    ownerEmail: string;
    roleScope: Role;
    rateLimitRpm: number;
  }): AgentRecord {
    return this.registry.createAgent(input);
  }
  setAgentStatus(tenantId: string, id: string, status: AgentStatus): AgentRecord | null {
    return this.registry.setAgentStatus(tenantId, id, status);
  }
  recordAgentCall(tenantId: string, agentId: string, blocked: boolean): void {
    this.registry.recordAgentCall(tenantId, agentId, blocked);
  }

  // --- Vault Secrets ---
  listVaultSecrets(tenantId: string): PublicVaultSecret[] {
    return this.registry.listVaultSecrets(tenantId);
  }
  getVaultSecretById(tenantId: string, id: string): VaultSecretRecord | null {
    return this.registry.getVaultSecretById(tenantId, id);
  }
  createVaultSecret(input: {
    tenantId: string;
    name: string;
    targetServerId: string | null;
    maskedPreview: string;
    ciphertext: string;
    iv: string;
    authTag: string;
    createdBy: string;
  }): PublicVaultSecret {
    return this.registry.createVaultSecret(input);
  }
  rotateVaultSecret(
    tenantId: string,
    id: string,
    next: { maskedPreview: string; ciphertext: string; iv: string; authTag: string },
  ): PublicVaultSecret | null {
    return this.registry.rotateVaultSecret(tenantId, id, next);
  }
  revokeVaultSecret(tenantId: string, id: string): PublicVaultSecret | null {
    return this.registry.revokeVaultSecret(tenantId, id);
  }

  // --- Traces, Approvals, Webhooks, Audit ---
  insertTrace(
    input: Omit<ToolTraceRecord, "id" | "createdAt"> & { createdAt?: string },
  ): ToolTraceRecord {
    return this.observability.insertTrace(input);
  }
  listTraces(
    tenantId: string,
    filters?: {
      decision?: string;
      agentName?: string;
      search?: string;
      minRisk?: number;
      limit?: number;
    },
  ): ToolTraceRecord[] {
    return this.observability.listTraces(tenantId, filters);
  }
  getTraceById(tenantId: string, id: string): ToolTraceRecord | null {
    return this.observability.getTraceById(tenantId, id);
  }

  createApproval(
    input: Omit<
      ApprovalRecord,
      | "id"
      | "status"
      | "reviewerEmail"
      | "reviewNote"
      | "executionResult"
      | "reviewedAt"
      | "executedAt"
      | "createdAt"
    >,
  ): ApprovalRecord {
    return this.observability.createApproval(input);
  }
  expireOverdueApprovals(tenantId: string): number {
    return this.observability.expireOverdueApprovals(tenantId);
  }
  listApprovals(tenantId: string, status?: string): ApprovalRecord[] {
    return this.observability.listApprovals(tenantId, status);
  }
  getApprovalById(tenantId: string, id: string): ApprovalRecord | null {
    return this.observability.getApprovalById(tenantId, id);
  }
  updateApprovalStatus(
    tenantId: string,
    id: string,
    patch: {
      status: ApprovalStatus;
      reviewerEmail?: string | null;
      reviewNote?: string | null;
      executionResult?: Record<string, unknown> | null;
      reviewedAt?: string | null;
      executedAt?: string | null;
    },
  ): ApprovalRecord | null {
    return this.observability.updateApprovalStatus(tenantId, id, patch);
  }

  listWebhookEndpoints(tenantId: string): PublicWebhookEndpoint[] {
    return this.observability.listWebhookEndpoints(tenantId);
  }
  listRawWebhookEndpoints(tenantId: string): WebhookEndpointRecord[] {
    return this.observability.listRawWebhookEndpoints(tenantId);
  }
  getWebhookEndpointById(tenantId: string, id: string): WebhookEndpointRecord | null {
    return this.observability.getWebhookEndpointById(tenantId, id);
  }
  deleteWebhookEndpoint(tenantId: string, id: string): boolean {
    return this.observability.deleteWebhookEndpoint(tenantId, id);
  }
  createWebhookEndpoint(input: {
    tenantId: string;
    name: string;
    url: string;
    events: string[];
    secretHash: string;
    signingKeyCiphertext: string;
    signingKeyIv: string;
    signingKeyTag: string;
  }): PublicWebhookEndpoint {
    return this.observability.createWebhookEndpoint(input);
  }
  insertWebhookDelivery(
    input: Omit<WebhookDeliveryRecord, "id" | "createdAt">,
  ): WebhookDeliveryRecord {
    return this.observability.insertWebhookDelivery(input);
  }
  listWebhookDeliveries(tenantId: string, limit?: number): WebhookDeliveryRecord[] {
    return this.observability.listWebhookDeliveries(tenantId, limit);
  }
  getWebhookDeliveryById(tenantId: string, id: string): WebhookDeliveryRecord | null {
    return this.observability.getWebhookDeliveryById(tenantId, id);
  }
  updateWebhookDelivery(
    tenantId: string,
    id: string,
    patch: Partial<
      Pick<
        WebhookDeliveryRecord,
        | "status"
        | "attempts"
        | "lastStatusCode"
        | "lastError"
        | "nextRetryAt"
        | "deliveredAt"
        | "signature"
      >
    >,
  ): WebhookDeliveryRecord | null {
    return this.observability.updateWebhookDelivery(tenantId, id, patch);
  }

  appendAudit(input: {
    tenantId: string;
    actorEmail: string;
    actorRole: string;
    action: string;
    resourceType: string;
    resourceId: string;
    summary: string;
    metadata?: Record<string, unknown>;
    createdAt?: string;
  }): AuditLogRecord {
    return this.observability.appendAudit(input);
  }
  listAuditLogs(tenantId: string, limit?: number): AuditLogRecord[] {
    return this.observability.listAuditLogs(tenantId, limit);
  }
  verifyTenantAuditChain(tenantId: string) {
    return this.observability.verifyTenantAuditChain(tenantId);
  }

  // --- Dashboard Overview ---
  getOverview(tenantId: string) {
    this.expireOverdueApprovals(tenantId);
    const traces = this.listTraces(tenantId, { limit: 200 });
    const agents = this.listAgents(tenantId);
    const policies = this.listPolicies(tenantId);
    const approvals = this.listApprovals(tenantId);
    const servers = this.listServers(tenantId);
    const auditVerification = this.verifyTenantAuditChain(tenantId);

    const decisionCounts: Record<TraceDecision, number> = {
      ALLOW: 0,
      DENY: 0,
      REQUIRE_APPROVAL: 0,
      REDACT: 0,
      RATE_LIMITED: 0,
      QUARANTINED: 0,
    };

    const latencies: number[] = [];
    let totalCostUsd = 0;
    let dlpRedactions = 0;

    for (const t of traces) {
      decisionCounts[t.decision] += 1;
      latencies.push(t.latencyMs);
      totalCostUsd += t.estimatedCostUsd;
      dlpRedactions += t.dlpFindings.length;
    }

    latencies.sort((a, b) => a - b);
    const avgLatencyMs =
      latencies.length > 0
        ? Number((latencies.reduce((a, b) => a + b, 0) / latencies.length).toFixed(2))
        : 0;
    const p95LatencyMs =
      latencies.length > 0
        ? Number(
            (
              latencies[Math.floor(latencies.length * 0.95)] ??
              latencies[latencies.length - 1] ??
              0
            ).toFixed(2),
          )
        : 0;

    const riskBuckets = [
      {
        label: "Low (0–29)",
        count: traces.filter((t) => t.riskScore < 30).length,
        color: "#10b981",
      },
      {
        label: "Medium (30–59)",
        count: traces.filter((t) => t.riskScore >= 30 && t.riskScore < 60).length,
        color: "#f59e0b",
      },
      {
        label: "High (60–79)",
        count: traces.filter((t) => t.riskScore >= 60 && t.riskScore < 80).length,
        color: "#f97316",
      },
      {
        label: "Critical (80–100)",
        count: traces.filter((t) => t.riskScore >= 80).length,
        color: "#f43f5e",
      },
    ];

    const now = Date.now();
    const bucketMs = 3 * 60 * 60 * 1000;
    const timeline = Array.from({ length: 8 }, (_, idx) => {
      const end = now - (7 - idx) * bucketMs;
      const start = end - bucketMs;
      const d = new Date(end);
      const label = `${String(d.getUTCHours()).padStart(2, "0")}:00`;
      const inBucket = traces.filter((t) => {
        const ts = Date.parse(t.createdAt);
        return ts >= start && ts < end;
      });
      return {
        label,
        allowed: inBucket.filter((t) => t.decision === "ALLOW" || t.decision === "REDACT").length,
        blocked: inBucket.filter(
          (t) =>
            t.decision === "DENY" || t.decision === "RATE_LIMITED" || t.decision === "QUARANTINED",
        ).length,
        approval: inBucket.filter((t) => t.decision === "REQUIRE_APPROVAL").length,
      };
    });

    const topPolicies = [...policies]
      .sort((a, b) => b.hitCount - a.hitCount)
      .slice(0, 5)
      .map((p) => ({
        id: p.id,
        name: p.name,
        action: p.action,
        hitCount: p.hitCount,
        enabled: p.enabled,
      }));

    return {
      kpis: {
        totalCalls: traces.length,
        blockedCalls:
          decisionCounts.DENY + decisionCounts.RATE_LIMITED + decisionCounts.QUARANTINED,
        pendingApprovals: approvals.filter((a) => a.status === "pending").length,
        dlpRedactions,
        avgLatencyMs,
        p95LatencyMs,
        totalCostUsd: Number(totalCostUsd.toFixed(4)),
        activeAgents: agents.filter((a) => a.status === "active").length,
        quarantinedAgents: agents.filter((a) => a.status === "quarantined").length,
        activeServers: servers.filter((s) => s.status === "active").length,
        activePolicies: policies.filter((p) => p.enabled).length,
      },
      decisionCounts,
      riskBuckets,
      timeline,
      topPolicies,
      recentTraces: traces.slice(0, 8),
      auditIntegrity: auditVerification,
    };
  }
}
