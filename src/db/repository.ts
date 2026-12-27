import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { computeAuditHash, GENESIS_HASH, verifyAuditChain } from "../core/audit-chain.js";
import type {
  AgentRecord,
  AgentStatus,
  ApiKeyRecord,
  ApprovalRecord,
  ApprovalStatus,
  ArgPattern,
  AuditLogRecord,
  DlpFinding,
  McpServerRecord,
  McpToolDef,
  PipelineSpan,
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
  WebhookDeliveryStatus,
  WebhookEndpointRecord,
} from "../shared/types.js";
import { withTransaction } from "./database.js";

function parseJson<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== "string") return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export class AgentGateRepository {
  constructor(private readonly db: DatabaseSync) {}

  // --- Tenants ---
  getTenantById(tenantId: string): TenantRecord | null {
    const row = this.db.prepare("SELECT * FROM tenants WHERE id = ?").get(tenantId) as
      Record<string, unknown> | undefined;
    return row ? this.mapTenant(row) : null;
  }

  getTenantBySlug(slug: string): TenantRecord | null {
    const row = this.db.prepare("SELECT * FROM tenants WHERE slug = ?").get(slug) as
      Record<string, unknown> | undefined;
    return row ? this.mapTenant(row) : null;
  }

  listTenants(): TenantRecord[] {
    const rows = this.db.prepare("SELECT * FROM tenants ORDER BY created_at ASC").all() as Record<
      string,
      unknown
    >[];
    return rows.map((r) => this.mapTenant(r));
  }

  insertTenant(input: Omit<TenantRecord, "createdAt" | "updatedAt">): TenantRecord {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO tenants (id, slug, name, plan, rate_limit_rpm, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(input.id, input.slug, input.name, input.plan, input.rateLimitRpm, now, now);
    return { ...input, createdAt: now, updatedAt: now };
  }

  // --- Users ---
  findUserByEmail(email: string, tenantId?: string): UserRecord | null {
    const row = tenantId
      ? (this.db
          .prepare("SELECT * FROM users WHERE tenant_id = ? AND lower(email) = lower(?)")
          .get(tenantId, email) as Record<string, unknown> | undefined)
      : (this.db.prepare("SELECT * FROM users WHERE lower(email) = lower(?) LIMIT 1").get(email) as
          Record<string, unknown> | undefined);
    return row ? this.mapUser(row) : null;
  }

  getUserById(tenantId: string, id: string): UserRecord | null {
    const row = this.db
      .prepare("SELECT * FROM users WHERE tenant_id = ? AND id = ?")
      .get(tenantId, id) as Record<string, unknown> | undefined;
    return row ? this.mapUser(row) : null;
  }

  listMembers(tenantId: string): PublicUser[] {
    const rows = this.db
      .prepare("SELECT * FROM users WHERE tenant_id = ? ORDER BY created_at ASC")
      .all(tenantId) as Record<string, unknown>[];
    return rows.map((r) => this.toPublicUser(this.mapUser(r)));
  }

  createUser(input: {
    id?: string;
    tenantId: string;
    email: string;
    fullName: string;
    passwordHash: string;
    role: Role;
  }): PublicUser {
    const id = input.id ?? crypto.randomUUID();
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO users (id, tenant_id, email, full_name, password_hash, role, status, created_at)
         VALUES (?, ?, ?, ?, ?, ?, 'active', ?)`,
      )
      .run(
        id,
        input.tenantId,
        input.email.toLowerCase(),
        input.fullName,
        input.passwordHash,
        input.role,
        now,
      );
    return {
      id,
      tenantId: input.tenantId,
      email: input.email.toLowerCase(),
      fullName: input.fullName,
      role: input.role,
      status: "active",
      lastLoginAt: null,
      createdAt: now,
    };
  }

  updateUserLogin(userId: string): void {
    this.db
      .prepare("UPDATE users SET last_login_at = ? WHERE id = ?")
      .run(new Date().toISOString(), userId);
  }

  updateMember(
    tenantId: string,
    userId: string,
    patch: { role?: Role; status?: "active" | "disabled" },
  ): PublicUser | null {
    const existing = this.getUserById(tenantId, userId);
    if (!existing) return null;
    const role = patch.role ?? existing.role;
    const status = patch.status ?? existing.status;
    this.db
      .prepare("UPDATE users SET role = ?, status = ? WHERE tenant_id = ? AND id = ?")
      .run(role, status, tenantId, userId);
    return this.toPublicUser({ ...existing, role, status });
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
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO api_keys (id, tenant_id, name, prefix, key_hash, scopes_json, role, created_by, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.tenantId,
        input.name,
        input.prefix,
        input.keyHash,
        JSON.stringify(input.scopes),
        input.role,
        input.createdBy,
        input.expiresAt,
        now,
      );
    return {
      id,
      tenantId: input.tenantId,
      name: input.name,
      prefix: input.prefix,
      keyHash: input.keyHash,
      scopes: input.scopes,
      role: input.role,
      createdBy: input.createdBy,
      lastUsedAt: null,
      revokedAt: null,
      expiresAt: input.expiresAt,
      createdAt: now,
    };
  }

  findApiKeyByHash(keyHash: string): ApiKeyRecord | null {
    const row = this.db.prepare("SELECT * FROM api_keys WHERE key_hash = ?").get(keyHash) as
      Record<string, unknown> | undefined;
    return row ? this.mapApiKey(row) : null;
  }

  touchApiKey(keyId: string): void {
    this.db
      .prepare("UPDATE api_keys SET last_used_at = ? WHERE id = ?")
      .run(new Date().toISOString(), keyId);
  }

  listApiKeys(tenantId: string): Omit<ApiKeyRecord, "keyHash">[] {
    const rows = this.db
      .prepare("SELECT * FROM api_keys WHERE tenant_id = ? ORDER BY created_at DESC")
      .all(tenantId) as Record<string, unknown>[];
    return rows.map((r) => {
      const k = this.mapApiKey(r);
      const { keyHash: _hash, ...pub } = k;
      return pub;
    });
  }

  revokeApiKey(tenantId: string, keyId: string): boolean {
    const res = this.db
      .prepare(
        "UPDATE api_keys SET revoked_at = ? WHERE tenant_id = ? AND id = ? AND revoked_at IS NULL",
      )
      .run(new Date().toISOString(), tenantId, keyId);
    return res.changes > 0;
  }

  // --- MCP Servers ---
  listServers(tenantId: string): McpServerRecord[] {
    const rows = this.db
      .prepare("SELECT * FROM mcp_servers WHERE tenant_id = ? ORDER BY name ASC")
      .all(tenantId) as Record<string, unknown>[];
    return rows.map((r) => this.mapServer(r));
  }

  getServerByName(tenantId: string, name: string): McpServerRecord | null {
    const row = this.db
      .prepare("SELECT * FROM mcp_servers WHERE tenant_id = ? AND name = ?")
      .get(tenantId, name) as Record<string, unknown> | undefined;
    return row ? this.mapServer(row) : null;
  }

  getServerById(tenantId: string, id: string): McpServerRecord | null {
    const row = this.db
      .prepare("SELECT * FROM mcp_servers WHERE tenant_id = ? AND id = ?")
      .get(tenantId, id) as Record<string, unknown> | undefined;
    return row ? this.mapServer(row) : null;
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
    const id = input.id ?? crypto.randomUUID();
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO mcp_servers (id, tenant_id, name, transport, endpoint, description, status, tools_json, last_health_check_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)`,
      )
      .run(
        id,
        input.tenantId,
        input.name,
        input.transport,
        input.endpoint,
        input.description,
        JSON.stringify(input.tools),
        now,
        now,
      );
    return {
      id,
      tenantId: input.tenantId,
      name: input.name,
      transport: input.transport,
      endpoint: input.endpoint,
      description: input.description,
      status: "active",
      tools: input.tools,
      lastHealthCheckAt: now,
      createdAt: now,
    };
  }

  setServerStatus(
    tenantId: string,
    id: string,
    status: "active" | "paused" | "degraded",
  ): McpServerRecord | null {
    const existing = this.getServerById(tenantId, id);
    if (!existing) return null;
    const now = new Date().toISOString();
    this.db
      .prepare(
        "UPDATE mcp_servers SET status = ?, last_health_check_at = ? WHERE tenant_id = ? AND id = ?",
      )
      .run(status, now, tenantId, id);
    return { ...existing, status, lastHealthCheckAt: now };
  }

  // --- Agents ---
  listAgents(tenantId: string): AgentRecord[] {
    const rows = this.db
      .prepare("SELECT * FROM agents WHERE tenant_id = ? ORDER BY created_at ASC")
      .all(tenantId) as Record<string, unknown>[];
    return rows.map((r) => this.mapAgent(r));
  }

  getAgentByName(tenantId: string, name: string): AgentRecord | null {
    const row = this.db
      .prepare("SELECT * FROM agents WHERE tenant_id = ? AND name = ?")
      .get(tenantId, name) as Record<string, unknown> | undefined;
    return row ? this.mapAgent(row) : null;
  }

  getAgentById(tenantId: string, id: string): AgentRecord | null {
    const row = this.db
      .prepare("SELECT * FROM agents WHERE tenant_id = ? AND id = ?")
      .get(tenantId, id) as Record<string, unknown> | undefined;
    return row ? this.mapAgent(row) : null;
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
    const id = input.id ?? crypto.randomUUID();
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO agents (id, tenant_id, name, framework, owner_email, role_scope, status, rate_limit_rpm, total_calls, blocked_calls, created_at)
         VALUES (?, ?, ?, ?, ?, ?, 'active', ?, 0, 0, ?)`,
      )
      .run(
        id,
        input.tenantId,
        input.name,
        input.framework,
        input.ownerEmail,
        input.roleScope,
        input.rateLimitRpm,
        now,
      );
    return {
      id,
      tenantId: input.tenantId,
      name: input.name,
      framework: input.framework,
      ownerEmail: input.ownerEmail,
      roleScope: input.roleScope,
      status: "active",
      rateLimitRpm: input.rateLimitRpm,
      totalCalls: 0,
      blockedCalls: 0,
      lastSeenAt: null,
      createdAt: now,
    };
  }

  setAgentStatus(tenantId: string, id: string, status: AgentStatus): AgentRecord | null {
    const existing = this.getAgentById(tenantId, id);
    if (!existing) return null;
    this.db
      .prepare("UPDATE agents SET status = ? WHERE tenant_id = ? AND id = ?")
      .run(status, tenantId, id);
    return { ...existing, status };
  }

  recordAgentCall(tenantId: string, agentId: string, blocked: boolean): void {
    this.db
      .prepare(
        `UPDATE agents
         SET total_calls = total_calls + 1,
             blocked_calls = blocked_calls + ?,
             last_seen_at = ?
         WHERE tenant_id = ? AND id = ?`,
      )
      .run(blocked ? 1 : 0, new Date().toISOString(), tenantId, agentId);
  }

  // --- Policies ---
  listPolicies(tenantId: string): PolicyRecord[] {
    const rows = this.db
      .prepare("SELECT * FROM policies WHERE tenant_id = ? ORDER BY priority ASC, created_at ASC")
      .all(tenantId) as Record<string, unknown>[];
    return rows.map((r) => this.mapPolicy(r));
  }

  getPolicyById(tenantId: string, id: string): PolicyRecord | null {
    const row = this.db
      .prepare("SELECT * FROM policies WHERE tenant_id = ? AND id = ?")
      .get(tenantId, id) as Record<string, unknown> | undefined;
    return row ? this.mapPolicy(row) : null;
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
    const id = input.id ?? crypto.randomUUID();
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO policies (
          id, tenant_id, name, description, priority, enabled, action,
          match_server_glob, match_tool_glob, match_role, min_risk_score,
          arg_patterns_json, hit_count, created_by, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`,
      )
      .run(
        id,
        input.tenantId,
        input.name,
        input.description,
        input.priority,
        input.enabled ? 1 : 0,
        input.action,
        input.matchServerGlob,
        input.matchToolGlob,
        input.matchRole,
        input.minRiskScore,
        JSON.stringify(input.argPatterns),
        input.createdBy,
        now,
        now,
      );
    return {
      ...input,
      id,
      hitCount: 0,
      createdAt: now,
      updatedAt: now,
    };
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
    const existing = this.getPolicyById(tenantId, id);
    if (!existing) return null;
    const next: PolicyRecord = {
      ...existing,
      ...patch,
      updatedAt: new Date().toISOString(),
    };
    this.db
      .prepare(
        `UPDATE policies
         SET name = ?, description = ?, priority = ?, enabled = ?, action = ?,
             match_server_glob = ?, match_tool_glob = ?, match_role = ?, min_risk_score = ?,
             arg_patterns_json = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ?`,
      )
      .run(
        next.name,
        next.description,
        next.priority,
        next.enabled ? 1 : 0,
        next.action,
        next.matchServerGlob,
        next.matchToolGlob,
        next.matchRole,
        next.minRiskScore,
        JSON.stringify(next.argPatterns),
        next.updatedAt,
        tenantId,
        id,
      );
    return next;
  }

  deletePolicy(tenantId: string, id: string): boolean {
    const res = this.db
      .prepare("DELETE FROM policies WHERE tenant_id = ? AND id = ?")
      .run(tenantId, id);
    return res.changes > 0;
  }

  incrementPolicyHit(tenantId: string, id: string): void {
    this.db
      .prepare("UPDATE policies SET hit_count = hit_count + 1 WHERE tenant_id = ? AND id = ?")
      .run(tenantId, id);
  }

  // --- Vault Secrets ---
  listVaultSecrets(tenantId: string): PublicVaultSecret[] {
    const rows = this.db
      .prepare("SELECT * FROM vault_secrets WHERE tenant_id = ? ORDER BY name ASC")
      .all(tenantId) as Record<string, unknown>[];
    return rows.map((r) => this.toPublicVault(this.mapVault(r)));
  }

  getVaultSecretById(tenantId: string, id: string): VaultSecretRecord | null {
    const row = this.db
      .prepare("SELECT * FROM vault_secrets WHERE tenant_id = ? AND id = ?")
      .get(tenantId, id) as Record<string, unknown> | undefined;
    return row ? this.mapVault(row) : null;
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
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO vault_secrets (
          id, tenant_id, name, target_server_id, masked_preview, ciphertext, iv, auth_tag,
          version, status, last_rotated_at, created_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 'active', ?, ?, ?)`,
      )
      .run(
        id,
        input.tenantId,
        input.name,
        input.targetServerId,
        input.maskedPreview,
        input.ciphertext,
        input.iv,
        input.authTag,
        now,
        input.createdBy,
        now,
      );
    return {
      id,
      tenantId: input.tenantId,
      name: input.name,
      targetServerId: input.targetServerId,
      maskedPreview: input.maskedPreview,
      version: 1,
      status: "active",
      lastRotatedAt: now,
      createdBy: input.createdBy,
      createdAt: now,
    };
  }

  rotateVaultSecret(
    tenantId: string,
    id: string,
    next: { maskedPreview: string; ciphertext: string; iv: string; authTag: string },
  ): PublicVaultSecret | null {
    const existing = this.getVaultSecretById(tenantId, id);
    if (!existing) return null;
    const now = new Date().toISOString();
    const version = existing.version + 1;
    this.db
      .prepare(
        `UPDATE vault_secrets
         SET masked_preview = ?, ciphertext = ?, iv = ?, auth_tag = ?, version = ?, status = 'active', last_rotated_at = ?
         WHERE tenant_id = ? AND id = ?`,
      )
      .run(next.maskedPreview, next.ciphertext, next.iv, next.authTag, version, now, tenantId, id);
    return this.toPublicVault({
      ...existing,
      ...next,
      version,
      status: "active",
      lastRotatedAt: now,
    });
  }

  revokeVaultSecret(tenantId: string, id: string): PublicVaultSecret | null {
    const existing = this.getVaultSecretById(tenantId, id);
    if (!existing) return null;
    this.db
      .prepare("UPDATE vault_secrets SET status = 'revoked' WHERE tenant_id = ? AND id = ?")
      .run(tenantId, id);
    return this.toPublicVault({ ...existing, status: "revoked" });
  }

  // --- Tool Traces ---
  insertTrace(
    input: Omit<ToolTraceRecord, "id" | "createdAt"> & { createdAt?: string },
  ): ToolTraceRecord {
    const id = crypto.randomUUID();
    const createdAt = input.createdAt ?? new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO tool_traces (
          id, tenant_id, trace_id, span_id, agent_id, agent_name, server_id, server_name, tool_name,
          decision, risk_score, matched_policy_id, matched_policy_name, reason,
          dlp_findings_json, redacted_args_json, redacted_result_json, pipeline_spans_json,
          latency_ms, estimated_cost_usd, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.tenantId,
        input.traceId,
        input.spanId,
        input.agentId,
        input.agentName,
        input.serverId,
        input.serverName,
        input.toolName,
        input.decision,
        input.riskScore,
        input.matchedPolicyId,
        input.matchedPolicyName,
        input.reason,
        JSON.stringify(input.dlpFindings),
        JSON.stringify(input.redactedArgs),
        input.redactedResult ? JSON.stringify(input.redactedResult) : null,
        JSON.stringify(input.pipelineSpans),
        input.latencyMs,
        input.estimatedCostUsd,
        createdAt,
      );
    return { ...input, id, createdAt };
  }

  listTraces(
    tenantId: string,
    filters: {
      decision?: string;
      agentName?: string;
      search?: string;
      minRisk?: number;
      limit?: number;
    } = {},
  ): ToolTraceRecord[] {
    const clauses: string[] = ["tenant_id = ?"];
    const params: (string | number)[] = [tenantId];

    if (filters.decision) {
      clauses.push("decision = ?");
      params.push(filters.decision);
    }
    if (filters.agentName) {
      clauses.push("agent_name = ?");
      params.push(filters.agentName);
    }
    if (typeof filters.minRisk === "number" && Number.isFinite(filters.minRisk)) {
      clauses.push("risk_score >= ?");
      params.push(filters.minRisk);
    }
    if (filters.search) {
      const like = `%${filters.search}%`;
      clauses.push(
        "(tool_name LIKE ? OR server_name LIKE ? OR agent_name LIKE ? OR reason LIKE ?)",
      );
      params.push(like, like, like, like);
    }

    const rawLimit =
      typeof filters.limit === "number" && Number.isFinite(filters.limit)
        ? Math.floor(filters.limit)
        : 50;
    const limit = Math.min(200, Math.max(1, rawLimit));
    params.push(limit);

    const rows = this.db
      .prepare(
        `SELECT * FROM tool_traces WHERE ${clauses.join(" AND ")} ORDER BY created_at DESC LIMIT ?`,
      )
      .all(...params) as Record<string, unknown>[];
    return rows.map((r) => this.mapTrace(r));
  }

  getTraceById(tenantId: string, id: string): ToolTraceRecord | null {
    const row = this.db
      .prepare("SELECT * FROM tool_traces WHERE tenant_id = ? AND (id = ? OR trace_id = ?)")
      .get(tenantId, id, id) as Record<string, unknown> | undefined;
    return row ? this.mapTrace(row) : null;
  }

  // --- Approvals ---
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
    const id = crypto.randomUUID();
    const createdAt = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO approvals (
          id, tenant_id, trace_id, agent_id, agent_name, server_name, tool_name,
          risk_score, matched_policy_name, reason, redacted_args_json, status, expires_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`,
      )
      .run(
        id,
        input.tenantId,
        input.traceId,
        input.agentId,
        input.agentName,
        input.serverName,
        input.toolName,
        input.riskScore,
        input.matchedPolicyName,
        input.reason,
        JSON.stringify(input.redactedArgs),
        input.expiresAt,
        createdAt,
      );
    return {
      ...input,
      id,
      status: "pending",
      reviewerEmail: null,
      reviewNote: null,
      executionResult: null,
      reviewedAt: null,
      executedAt: null,
      createdAt,
    };
  }

  expireOverdueApprovals(tenantId: string): number {
    const now = new Date().toISOString();
    const res = this.db
      .prepare(
        `UPDATE approvals SET status = 'expired'
         WHERE tenant_id = ? AND status = 'pending' AND expires_at < ?`,
      )
      .run(tenantId, now);
    return Number(res.changes);
  }

  listApprovals(tenantId: string, status?: string): ApprovalRecord[] {
    this.expireOverdueApprovals(tenantId);
    const rows = status
      ? (this.db
          .prepare(
            "SELECT * FROM approvals WHERE tenant_id = ? AND status = ? ORDER BY created_at DESC",
          )
          .all(tenantId, status) as Record<string, unknown>[])
      : (this.db
          .prepare("SELECT * FROM approvals WHERE tenant_id = ? ORDER BY created_at DESC")
          .all(tenantId) as Record<string, unknown>[]);
    return rows.map((r) => this.mapApproval(r));
  }

  getApprovalById(tenantId: string, id: string): ApprovalRecord | null {
    this.expireOverdueApprovals(tenantId);
    const row = this.db
      .prepare("SELECT * FROM approvals WHERE tenant_id = ? AND id = ?")
      .get(tenantId, id) as Record<string, unknown> | undefined;
    return row ? this.mapApproval(row) : null;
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
    const existing = this.getApprovalById(tenantId, id);
    if (!existing) return null;
    const next: ApprovalRecord = {
      ...existing,
      ...patch,
    };
    this.db
      .prepare(
        `UPDATE approvals
         SET status = ?, reviewer_email = ?, review_note = ?, execution_result_json = ?,
             reviewed_at = ?, executed_at = ?
         WHERE tenant_id = ? AND id = ?`,
      )
      .run(
        next.status,
        next.reviewerEmail,
        next.reviewNote,
        next.executionResult ? JSON.stringify(next.executionResult) : null,
        next.reviewedAt,
        next.executedAt,
        tenantId,
        id,
      );
    return next;
  }

  // --- Webhooks ---
  listWebhookEndpoints(tenantId: string): PublicWebhookEndpoint[] {
    const rows = this.db
      .prepare("SELECT * FROM webhook_endpoints WHERE tenant_id = ? ORDER BY created_at DESC")
      .all(tenantId) as Record<string, unknown>[];
    return rows.map((r) => this.toPublicWebhook(this.mapWebhookEndpoint(r)));
  }

  listRawWebhookEndpoints(tenantId: string): WebhookEndpointRecord[] {
    const rows = this.db
      .prepare("SELECT * FROM webhook_endpoints WHERE tenant_id = ? AND enabled = 1")
      .all(tenantId) as Record<string, unknown>[];
    return rows.map((r) => this.mapWebhookEndpoint(r));
  }

  getWebhookEndpointById(tenantId: string, id: string): WebhookEndpointRecord | null {
    const row = this.db
      .prepare("SELECT * FROM webhook_endpoints WHERE tenant_id = ? AND id = ?")
      .get(tenantId, id) as Record<string, unknown> | undefined;
    return row ? this.mapWebhookEndpoint(row) : null;
  }

  deleteWebhookEndpoint(tenantId: string, id: string): boolean {
    const res = this.db
      .prepare("DELETE FROM webhook_endpoints WHERE tenant_id = ? AND id = ?")
      .run(tenantId, id);
    return Number(res.changes) > 0;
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
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO webhook_endpoints (
          id, tenant_id, name, url, events_json, secret_hash,
          signing_key_ciphertext, signing_key_iv, signing_key_tag, enabled, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`,
      )
      .run(
        id,
        input.tenantId,
        input.name,
        input.url,
        JSON.stringify(input.events),
        input.secretHash,
        input.signingKeyCiphertext,
        input.signingKeyIv,
        input.signingKeyTag,
        now,
      );
    return {
      id,
      tenantId: input.tenantId,
      name: input.name,
      url: input.url,
      events: input.events,
      enabled: true,
      createdAt: now,
    };
  }

  insertWebhookDelivery(
    input: Omit<WebhookDeliveryRecord, "id" | "createdAt">,
  ): WebhookDeliveryRecord {
    const id = crypto.randomUUID();
    const createdAt = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO webhook_deliveries (
          id, tenant_id, endpoint_id, event_type, payload_json, signature, status,
          attempts, last_status_code, last_error, next_retry_at, delivered_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.tenantId,
        input.endpointId,
        input.eventType,
        JSON.stringify(input.payload),
        input.signature,
        input.status,
        input.attempts,
        input.lastStatusCode,
        input.lastError,
        input.nextRetryAt,
        input.deliveredAt,
        createdAt,
      );
    return { ...input, id, createdAt };
  }

  listWebhookDeliveries(tenantId: string, limit = 50): WebhookDeliveryRecord[] {
    const safeLimit = Number.isFinite(limit) ? Math.min(200, Math.max(1, Math.floor(limit))) : 50;
    const rows = this.db
      .prepare(
        "SELECT * FROM webhook_deliveries WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?",
      )
      .all(tenantId, safeLimit) as Record<string, unknown>[];
    return rows.map((r) => this.mapWebhookDelivery(r));
  }

  getWebhookDeliveryById(tenantId: string, id: string): WebhookDeliveryRecord | null {
    const row = this.db
      .prepare("SELECT * FROM webhook_deliveries WHERE tenant_id = ? AND id = ?")
      .get(tenantId, id) as Record<string, unknown> | undefined;
    return row ? this.mapWebhookDelivery(row) : null;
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
    const existing = this.getWebhookDeliveryById(tenantId, id);
    if (!existing) return null;
    const next = { ...existing, ...patch };
    this.db
      .prepare(
        `UPDATE webhook_deliveries
         SET status = ?, attempts = ?, last_status_code = ?, last_error = ?,
             next_retry_at = ?, delivered_at = ?, signature = ?
         WHERE tenant_id = ? AND id = ?`,
      )
      .run(
        next.status,
        next.attempts,
        next.lastStatusCode,
        next.lastError,
        next.nextRetryAt,
        next.deliveredAt,
        next.signature,
        tenantId,
        id,
      );
    return next;
  }

  // --- Audit Logs (Hash Chain) ---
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
    return withTransaction(this.db, () => {
      const latest = this.db
        .prepare(
          "SELECT seq, entry_hash FROM audit_logs WHERE tenant_id = ? ORDER BY seq DESC LIMIT 1",
        )
        .get(input.tenantId) as { seq: number; entry_hash: string } | undefined;

      const seq = latest ? Number(latest.seq) + 1 : 1;
      const prevHash = latest ? latest.entry_hash : GENESIS_HASH;
      const id = crypto.randomUUID();
      const createdAt = input.createdAt ?? new Date().toISOString();
      const metadata = input.metadata ?? {};
      const entryHash = computeAuditHash({
        tenantId: input.tenantId,
        seq,
        actorEmail: input.actorEmail,
        actorRole: input.actorRole,
        action: input.action,
        resourceType: input.resourceType,
        resourceId: input.resourceId,
        summary: input.summary,
        metadata,
        prevHash,
        createdAt,
      });

      this.db
        .prepare(
          `INSERT INTO audit_logs (
            id, tenant_id, seq, actor_email, actor_role, action, resource_type,
            resource_id, summary, metadata_json, prev_hash, entry_hash, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          id,
          input.tenantId,
          seq,
          input.actorEmail,
          input.actorRole,
          input.action,
          input.resourceType,
          input.resourceId,
          input.summary,
          JSON.stringify(metadata),
          prevHash,
          entryHash,
          createdAt,
        );

      return {
        id,
        tenantId: input.tenantId,
        seq,
        actorEmail: input.actorEmail,
        actorRole: input.actorRole,
        action: input.action,
        resourceType: input.resourceType,
        resourceId: input.resourceId,
        summary: input.summary,
        metadata,
        prevHash,
        entryHash,
        createdAt,
      };
    });
  }

  listAuditLogs(tenantId: string, limit = 100): AuditLogRecord[] {
    const safeLimit = Number.isFinite(limit) ? Math.min(500, Math.max(1, Math.floor(limit))) : 100;
    const rows = this.db
      .prepare("SELECT * FROM audit_logs WHERE tenant_id = ? ORDER BY seq DESC LIMIT ?")
      .all(tenantId, safeLimit) as Record<string, unknown>[];
    return rows.map((r) => this.mapAudit(r));
  }

  verifyTenantAuditChain(tenantId: string) {
    const rows = this.db
      .prepare("SELECT * FROM audit_logs WHERE tenant_id = ? ORDER BY seq ASC")
      .all(tenantId) as Record<string, unknown>[];
    return verifyAuditChain(rows.map((r) => this.mapAudit(r)));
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

    // Build 8-bucket timeline from recent traces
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

  // --- Mappers ---
  private mapTenant(r: Record<string, unknown>): TenantRecord {
    return {
      id: String(r.id),
      slug: String(r.slug),
      name: String(r.name),
      plan: String(r.plan) as TenantRecord["plan"],
      rateLimitRpm: Number(r.rate_limit_rpm),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    };
  }

  private mapUser(r: Record<string, unknown>): UserRecord {
    return {
      id: String(r.id),
      tenantId: String(r.tenant_id),
      email: String(r.email),
      fullName: String(r.full_name),
      passwordHash: String(r.password_hash),
      role: String(r.role) as Role,
      status: String(r.status) as "active" | "disabled",
      lastLoginAt: r.last_login_at ? String(r.last_login_at) : null,
      createdAt: String(r.created_at),
    };
  }

  private toPublicUser(u: UserRecord): PublicUser {
    const { passwordHash: _pw, ...pub } = u;
    return pub;
  }

  private mapApiKey(r: Record<string, unknown>): ApiKeyRecord {
    return {
      id: String(r.id),
      tenantId: String(r.tenant_id),
      name: String(r.name),
      prefix: String(r.prefix),
      keyHash: String(r.key_hash),
      scopes: parseJson<string[]>(r.scopes_json, []),
      role: String(r.role) as Role,
      createdBy: r.created_by ? String(r.created_by) : null,
      lastUsedAt: r.last_used_at ? String(r.last_used_at) : null,
      revokedAt: r.revoked_at ? String(r.revoked_at) : null,
      expiresAt: r.expires_at ? String(r.expires_at) : null,
      createdAt: String(r.created_at),
    };
  }

  private mapServer(r: Record<string, unknown>): McpServerRecord {
    return {
      id: String(r.id),
      tenantId: String(r.tenant_id),
      name: String(r.name),
      transport: String(r.transport) as McpServerRecord["transport"],
      endpoint: String(r.endpoint),
      description: String(r.description),
      status: String(r.status) as McpServerRecord["status"],
      tools: parseJson<McpToolDef[]>(r.tools_json, []),
      lastHealthCheckAt: r.last_health_check_at ? String(r.last_health_check_at) : null,
      createdAt: String(r.created_at),
    };
  }

  private mapAgent(r: Record<string, unknown>): AgentRecord {
    return {
      id: String(r.id),
      tenantId: String(r.tenant_id),
      name: String(r.name),
      framework: String(r.framework),
      ownerEmail: String(r.owner_email),
      roleScope: String(r.role_scope) as Role,
      status: String(r.status) as AgentStatus,
      rateLimitRpm: Number(r.rate_limit_rpm),
      totalCalls: Number(r.total_calls),
      blockedCalls: Number(r.blocked_calls),
      lastSeenAt: r.last_seen_at ? String(r.last_seen_at) : null,
      createdAt: String(r.created_at),
    };
  }

  private mapPolicy(r: Record<string, unknown>): PolicyRecord {
    return {
      id: String(r.id),
      tenantId: String(r.tenant_id),
      name: String(r.name),
      description: String(r.description),
      priority: Number(r.priority),
      enabled: Number(r.enabled) === 1,
      action: String(r.action) as PolicyAction,
      matchServerGlob: String(r.match_server_glob),
      matchToolGlob: String(r.match_tool_glob),
      matchRole: r.match_role ? (String(r.match_role) as Role) : null,
      minRiskScore: Number(r.min_risk_score),
      argPatterns: parseJson<ArgPattern[]>(r.arg_patterns_json, []),
      hitCount: Number(r.hit_count),
      createdBy: String(r.created_by),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    };
  }

  private mapVault(r: Record<string, unknown>): VaultSecretRecord {
    return {
      id: String(r.id),
      tenantId: String(r.tenant_id),
      name: String(r.name),
      targetServerId: r.target_server_id ? String(r.target_server_id) : null,
      maskedPreview: String(r.masked_preview),
      ciphertext: String(r.ciphertext),
      iv: String(r.iv),
      authTag: String(r.auth_tag),
      version: Number(r.version),
      status: String(r.status) as "active" | "revoked",
      lastRotatedAt: String(r.last_rotated_at),
      createdBy: String(r.created_by),
      createdAt: String(r.created_at),
    };
  }

  private toPublicVault(v: VaultSecretRecord): PublicVaultSecret {
    const { ciphertext: _c, iv: _iv, authTag: _t, ...pub } = v;
    return pub;
  }

  private mapTrace(r: Record<string, unknown>): ToolTraceRecord {
    return {
      id: String(r.id),
      tenantId: String(r.tenant_id),
      traceId: String(r.trace_id),
      spanId: String(r.span_id),
      agentId: r.agent_id ? String(r.agent_id) : null,
      agentName: String(r.agent_name),
      serverId: r.server_id ? String(r.server_id) : null,
      serverName: String(r.server_name),
      toolName: String(r.tool_name),
      decision: String(r.decision) as TraceDecision,
      riskScore: Number(r.risk_score),
      matchedPolicyId: r.matched_policy_id ? String(r.matched_policy_id) : null,
      matchedPolicyName: r.matched_policy_name ? String(r.matched_policy_name) : null,
      reason: String(r.reason),
      dlpFindings: parseJson<DlpFinding[]>(r.dlp_findings_json, []),
      redactedArgs: parseJson<Record<string, unknown>>(r.redacted_args_json, {}),
      redactedResult: r.redacted_result_json
        ? parseJson<Record<string, unknown>>(r.redacted_result_json, {})
        : null,
      pipelineSpans: parseJson<PipelineSpan[]>(r.pipeline_spans_json, []),
      latencyMs: Number(r.latency_ms),
      estimatedCostUsd: Number(r.estimated_cost_usd),
      createdAt: String(r.created_at),
    };
  }

  private mapApproval(r: Record<string, unknown>): ApprovalRecord {
    return {
      id: String(r.id),
      tenantId: String(r.tenant_id),
      traceId: String(r.trace_id),
      agentId: r.agent_id ? String(r.agent_id) : null,
      agentName: String(r.agent_name),
      serverName: String(r.server_name),
      toolName: String(r.tool_name),
      riskScore: Number(r.risk_score),
      matchedPolicyName: String(r.matched_policy_name),
      reason: String(r.reason),
      redactedArgs: parseJson<Record<string, unknown>>(r.redacted_args_json, {}),
      status: String(r.status) as ApprovalStatus,
      reviewerEmail: r.reviewer_email ? String(r.reviewer_email) : null,
      reviewNote: r.review_note ? String(r.review_note) : null,
      executionResult: r.execution_result_json
        ? parseJson<Record<string, unknown>>(r.execution_result_json, {})
        : null,
      expiresAt: String(r.expires_at),
      reviewedAt: r.reviewed_at ? String(r.reviewed_at) : null,
      executedAt: r.executed_at ? String(r.executed_at) : null,
      createdAt: String(r.created_at),
    };
  }

  private mapWebhookEndpoint(r: Record<string, unknown>): WebhookEndpointRecord {
    return {
      id: String(r.id),
      tenantId: String(r.tenant_id),
      name: String(r.name),
      url: String(r.url),
      events: parseJson<string[]>(r.events_json, []),
      secretHash: String(r.secret_hash),
      signingKeyCiphertext: String(r.signing_key_ciphertext),
      signingKeyIv: String(r.signing_key_iv),
      signingKeyTag: String(r.signing_key_tag),
      enabled: Number(r.enabled) === 1,
      createdAt: String(r.created_at),
    };
  }

  private toPublicWebhook(e: WebhookEndpointRecord): PublicWebhookEndpoint {
    return {
      id: e.id,
      tenantId: e.tenantId,
      name: e.name,
      url: e.url,
      events: e.events,
      enabled: e.enabled,
      createdAt: e.createdAt,
    };
  }

  private mapWebhookDelivery(r: Record<string, unknown>): WebhookDeliveryRecord {
    return {
      id: String(r.id),
      tenantId: String(r.tenant_id),
      endpointId: String(r.endpoint_id),
      eventType: String(r.event_type),
      payload: parseJson<Record<string, unknown>>(r.payload_json, {}),
      signature: String(r.signature),
      status: String(r.status) as WebhookDeliveryStatus,
      attempts: Number(r.attempts),
      lastStatusCode:
        r.last_status_code !== null && r.last_status_code !== undefined
          ? Number(r.last_status_code)
          : null,
      lastError: r.last_error ? String(r.last_error) : null,
      nextRetryAt: r.next_retry_at ? String(r.next_retry_at) : null,
      deliveredAt: r.delivered_at ? String(r.delivered_at) : null,
      createdAt: String(r.created_at),
    };
  }

  private mapAudit(r: Record<string, unknown>): AuditLogRecord {
    return {
      id: String(r.id),
      tenantId: String(r.tenant_id),
      seq: Number(r.seq),
      actorEmail: String(r.actor_email),
      actorRole: String(r.actor_role),
      action: String(r.action),
      resourceType: String(r.resource_type),
      resourceId: String(r.resource_id),
      summary: String(r.summary),
      metadata: parseJson<Record<string, unknown>>(r.metadata_json, {}),
      prevHash: String(r.prev_hash),
      entryHash: String(r.entry_hash),
      createdAt: String(r.created_at),
    };
  }
}
