import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { computeAuditHash, GENESIS_HASH, verifyAuditChain } from "../../core/audit-chain.js";
import type {
  ApprovalRecord,
  ApprovalStatus,
  AuditLogRecord,
  PublicWebhookEndpoint,
  ToolTraceRecord,
  WebhookDeliveryRecord,
  WebhookEndpointRecord,
} from "../../shared/types.js";
import { withTransaction } from "../database.js";
import {
  clampLimit,
  mapApproval,
  mapAudit,
  mapTrace,
  mapWebhookDelivery,
  mapWebhookEndpoint,
  toPublicWebhook,
} from "../mappers.js";

export class ObservabilityRepository {
  constructor(private readonly db: DatabaseSync) {}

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

    params.push(clampLimit(filters.limit, 50, 200));

    const rows = this.db
      .prepare(
        `SELECT * FROM tool_traces WHERE ${clauses.join(" AND ")} ORDER BY created_at DESC LIMIT ?`,
      )
      .all(...params) as Record<string, unknown>[];
    return rows.map((r) => mapTrace(r));
  }

  getTraceById(tenantId: string, id: string): ToolTraceRecord | null {
    const row = this.db
      .prepare("SELECT * FROM tool_traces WHERE tenant_id = ? AND (id = ? OR trace_id = ?)")
      .get(tenantId, id, id) as Record<string, unknown> | undefined;
    return row ? mapTrace(row) : null;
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
    return rows.map((r) => mapApproval(r));
  }

  getApprovalById(tenantId: string, id: string): ApprovalRecord | null {
    this.expireOverdueApprovals(tenantId);
    const row = this.db
      .prepare("SELECT * FROM approvals WHERE tenant_id = ? AND id = ?")
      .get(tenantId, id) as Record<string, unknown> | undefined;
    return row ? mapApproval(row) : null;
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
    const next: ApprovalRecord = { ...existing, ...patch };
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
    return rows.map((r) => toPublicWebhook(mapWebhookEndpoint(r)));
  }

  listRawWebhookEndpoints(tenantId: string): WebhookEndpointRecord[] {
    const rows = this.db
      .prepare("SELECT * FROM webhook_endpoints WHERE tenant_id = ? AND enabled = 1")
      .all(tenantId) as Record<string, unknown>[];
    return rows.map((r) => mapWebhookEndpoint(r));
  }

  getWebhookEndpointById(tenantId: string, id: string): WebhookEndpointRecord | null {
    const row = this.db
      .prepare("SELECT * FROM webhook_endpoints WHERE tenant_id = ? AND id = ?")
      .get(tenantId, id) as Record<string, unknown> | undefined;
    return row ? mapWebhookEndpoint(row) : null;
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
    const safeLimit = clampLimit(limit, 50, 200);
    const rows = this.db
      .prepare(
        "SELECT * FROM webhook_deliveries WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?",
      )
      .all(tenantId, safeLimit) as Record<string, unknown>[];
    return rows.map((r) => mapWebhookDelivery(r));
  }

  getWebhookDeliveryById(tenantId: string, id: string): WebhookDeliveryRecord | null {
    const row = this.db
      .prepare("SELECT * FROM webhook_deliveries WHERE tenant_id = ? AND id = ?")
      .get(tenantId, id) as Record<string, unknown> | undefined;
    return row ? mapWebhookDelivery(row) : null;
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
    const safeLimit = clampLimit(limit, 100, 500);
    const rows = this.db
      .prepare("SELECT * FROM audit_logs WHERE tenant_id = ? ORDER BY seq DESC LIMIT ?")
      .all(tenantId, safeLimit) as Record<string, unknown>[];
    return rows.map((r) => mapAudit(r));
  }

  verifyTenantAuditChain(tenantId: string) {
    const rows = this.db
      .prepare("SELECT * FROM audit_logs WHERE tenant_id = ? ORDER BY seq ASC")
      .all(tenantId) as Record<string, unknown>[];
    return verifyAuditChain(rows.map((r) => mapAudit(r)));
  }
}
