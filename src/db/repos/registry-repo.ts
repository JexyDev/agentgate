import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import type {
  AgentRecord,
  AgentStatus,
  McpServerRecord,
  McpToolDef,
  PublicVaultSecret,
  Role,
  VaultSecretRecord,
} from "../../shared/types.js";
import { mapAgent, mapServer, mapVault, toPublicVault } from "../mappers.js";

export class RegistryRepository {
  constructor(private readonly db: DatabaseSync) {}

  // --- MCP Servers ---
  listServers(tenantId: string): McpServerRecord[] {
    const rows = this.db
      .prepare("SELECT * FROM mcp_servers WHERE tenant_id = ? ORDER BY name ASC")
      .all(tenantId) as Record<string, unknown>[];
    return rows.map((r) => mapServer(r));
  }

  getServerByName(tenantId: string, name: string): McpServerRecord | null {
    const row = this.db
      .prepare("SELECT * FROM mcp_servers WHERE tenant_id = ? AND name = ?")
      .get(tenantId, name) as Record<string, unknown> | undefined;
    return row ? mapServer(row) : null;
  }

  getServerById(tenantId: string, id: string): McpServerRecord | null {
    const row = this.db
      .prepare("SELECT * FROM mcp_servers WHERE tenant_id = ? AND id = ?")
      .get(tenantId, id) as Record<string, unknown> | undefined;
    return row ? mapServer(row) : null;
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
    return rows.map((r) => mapAgent(r));
  }

  getAgentByName(tenantId: string, name: string): AgentRecord | null {
    const row = this.db
      .prepare("SELECT * FROM agents WHERE tenant_id = ? AND name = ?")
      .get(tenantId, name) as Record<string, unknown> | undefined;
    return row ? mapAgent(row) : null;
  }

  getAgentById(tenantId: string, id: string): AgentRecord | null {
    const row = this.db
      .prepare("SELECT * FROM agents WHERE tenant_id = ? AND id = ?")
      .get(tenantId, id) as Record<string, unknown> | undefined;
    return row ? mapAgent(row) : null;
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

  // --- Vault Secrets ---
  listVaultSecrets(tenantId: string): PublicVaultSecret[] {
    const rows = this.db
      .prepare("SELECT * FROM vault_secrets WHERE tenant_id = ? ORDER BY name ASC")
      .all(tenantId) as Record<string, unknown>[];
    return rows.map((r) => toPublicVault(mapVault(r)));
  }

  getVaultSecretById(tenantId: string, id: string): VaultSecretRecord | null {
    const row = this.db
      .prepare("SELECT * FROM vault_secrets WHERE tenant_id = ? AND id = ?")
      .get(tenantId, id) as Record<string, unknown> | undefined;
    return row ? mapVault(row) : null;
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
    return toPublicVault({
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
    return toPublicVault({ ...existing, status: "revoked" });
  }
}
