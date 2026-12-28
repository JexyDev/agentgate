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

export function parseJson<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== "string") return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function clampLimit(raw: number | undefined, fallback: number, max: number): number {
  if (typeof raw !== "number" || !Number.isFinite(raw)) {
    return fallback;
  }
  return Math.min(max, Math.max(1, Math.floor(raw)));
}

export function mapTenant(r: Record<string, unknown>): TenantRecord {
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

export function mapUser(r: Record<string, unknown>): UserRecord {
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

export function toPublicUser(u: UserRecord): PublicUser {
  const { passwordHash: _pw, ...pub } = u;
  return pub;
}

export function mapApiKey(r: Record<string, unknown>): ApiKeyRecord {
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

export function mapServer(r: Record<string, unknown>): McpServerRecord {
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

export function mapAgent(r: Record<string, unknown>): AgentRecord {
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

export function mapPolicy(r: Record<string, unknown>): PolicyRecord {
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

export function mapVault(r: Record<string, unknown>): VaultSecretRecord {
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

export function toPublicVault(v: VaultSecretRecord): PublicVaultSecret {
  const { ciphertext: _c, iv: _iv, authTag: _t, ...pub } = v;
  return pub;
}

export function mapTrace(r: Record<string, unknown>): ToolTraceRecord {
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

export function mapApproval(r: Record<string, unknown>): ApprovalRecord {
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

export function mapWebhookEndpoint(r: Record<string, unknown>): WebhookEndpointRecord {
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

export function toPublicWebhook(e: WebhookEndpointRecord): PublicWebhookEndpoint {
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

export function mapWebhookDelivery(r: Record<string, unknown>): WebhookDeliveryRecord {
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

export function mapAudit(r: Record<string, unknown>): AuditLogRecord {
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
