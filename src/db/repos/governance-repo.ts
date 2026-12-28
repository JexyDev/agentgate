import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import type {
  ApiKeyRecord,
  ArgPattern,
  PolicyAction,
  PolicyRecord,
  PublicUser,
  Role,
  TenantRecord,
  UserRecord,
} from "../../shared/types.js";
import { mapApiKey, mapPolicy, mapTenant, mapUser, toPublicUser } from "../mappers.js";

export class GovernanceRepository {
  private readonly policyCache = new Map<string, PolicyRecord[]>();

  constructor(private readonly db: DatabaseSync) {}

  invalidatePolicyCache(tenantId: string): void {
    this.policyCache.delete(tenantId);
  }

  // --- Tenants ---
  getTenantById(tenantId: string): TenantRecord | null {
    const row = this.db.prepare("SELECT * FROM tenants WHERE id = ?").get(tenantId) as
      Record<string, unknown> | undefined;
    return row ? mapTenant(row) : null;
  }

  getTenantBySlug(slug: string): TenantRecord | null {
    const row = this.db.prepare("SELECT * FROM tenants WHERE slug = ?").get(slug) as
      Record<string, unknown> | undefined;
    return row ? mapTenant(row) : null;
  }

  listTenants(): TenantRecord[] {
    const rows = this.db.prepare("SELECT * FROM tenants ORDER BY created_at ASC").all() as Record<
      string,
      unknown
    >[];
    return rows.map((r) => mapTenant(r));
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
    return row ? mapUser(row) : null;
  }

  getUserById(tenantId: string, id: string): UserRecord | null {
    const row = this.db
      .prepare("SELECT * FROM users WHERE tenant_id = ? AND id = ?")
      .get(tenantId, id) as Record<string, unknown> | undefined;
    return row ? mapUser(row) : null;
  }

  listMembers(tenantId: string): PublicUser[] {
    const rows = this.db
      .prepare("SELECT * FROM users WHERE tenant_id = ? ORDER BY created_at ASC")
      .all(tenantId) as Record<string, unknown>[];
    return rows.map((r) => toPublicUser(mapUser(r)));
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
    return toPublicUser({ ...existing, role, status });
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
    return row ? mapApiKey(row) : null;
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
      const k = mapApiKey(r);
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

  // --- Policies (cached per tenant, invalidated on writes) ---
  listPolicies(tenantId: string): PolicyRecord[] {
    const cached = this.policyCache.get(tenantId);
    if (cached) {
      return cached.map((p) => ({
        ...p,
        argPatterns: p.argPatterns.map((a) => ({ ...a })),
      }));
    }
    const rows = this.db
      .prepare("SELECT * FROM policies WHERE tenant_id = ? ORDER BY priority ASC, created_at ASC")
      .all(tenantId) as Record<string, unknown>[];
    const mapped = rows.map((r) => mapPolicy(r));
    this.policyCache.set(tenantId, mapped);
    return mapped.map((p) => ({
      ...p,
      argPatterns: p.argPatterns.map((a) => ({ ...a })),
    }));
  }

  getPolicyById(tenantId: string, id: string): PolicyRecord | null {
    const row = this.db
      .prepare("SELECT * FROM policies WHERE tenant_id = ? AND id = ?")
      .get(tenantId, id) as Record<string, unknown> | undefined;
    return row ? mapPolicy(row) : null;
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
    this.invalidatePolicyCache(input.tenantId);
    return { ...input, id, hitCount: 0, createdAt: now, updatedAt: now };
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
    const next: PolicyRecord = { ...existing, ...patch, updatedAt: new Date().toISOString() };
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
    this.invalidatePolicyCache(tenantId);
    return next;
  }

  deletePolicy(tenantId: string, id: string): boolean {
    const res = this.db
      .prepare("DELETE FROM policies WHERE tenant_id = ? AND id = ?")
      .run(tenantId, id);
    if (res.changes > 0) {
      this.invalidatePolicyCache(tenantId);
      return true;
    }
    return false;
  }

  incrementPolicyHit(tenantId: string, id: string): void {
    this.db
      .prepare("UPDATE policies SET hit_count = hit_count + 1 WHERE tenant_id = ? AND id = ?")
      .run(tenantId, id);
    this.invalidatePolicyCache(tenantId);
  }
}
