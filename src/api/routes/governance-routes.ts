import { generateApiKey, hashPassword } from "../../core/crypto.js";
import { assertApprovalTransition } from "../../core/state-machine.js";
import { executeSandboxTool } from "../../mcp/upstream-registry.js";
import { ALL_ROLES, getRoleMatrix } from "../../shared/rbac.js";
import {
  approvalDecisionSchema,
  createApiKeySchema,
  createMemberSchema,
  createPolicySchema,
  updateMemberSchema,
  updatePolicySchema,
} from "../../shared/schemas.js";
import { requirePermission } from "../auth-middleware.js";
import { HttpError, parseWithSchema, readJsonBody, sendJson } from "../http-utils.js";
import { getIdempotencyKey, type RouteContext } from "./context.js";

export async function handleGovernanceRoutes(ctx: RouteContext): Promise<boolean> {
  const { req, res, url, pathname, method, auth, repo } = ctx;

  // --- Policies ---
  if (method === "GET" && pathname === "/api/v1/policies") {
    requirePermission(auth, "policies:read");
    sendJson(res, 200, { policies: repo.listPolicies(auth.tenantId) });
    return true;
  }

  if (method === "POST" && pathname === "/api/v1/policies") {
    requirePermission(auth, "policies:write");
    const idemKey = getIdempotencyKey(req);
    if (idemKey) {
      const cached = repo.getIdempotentResponse(auth.tenantId, idemKey, pathname);
      if (cached) {
        res.setHeader("X-Idempotent-Replay", "true");
        sendJson(res, cached.statusCode, cached.body);
        return true;
      }
    }
    const body = parseWithSchema(createPolicySchema, await readJsonBody(req));
    const policy = repo.createPolicy({
      tenantId: auth.tenantId,
      ...body,
      createdBy: auth.actorEmail,
    });
    repo.appendAudit({
      tenantId: auth.tenantId,
      actorEmail: auth.actorEmail,
      actorRole: auth.role,
      action: "policy.created",
      resourceType: "policy",
      resourceId: policy.id,
      summary: `Created policy "${policy.name}" (${policy.action}, priority ${policy.priority})`,
    });
    const payload = { policy };
    if (idemKey) {
      repo.saveIdempotentResponse(auth.tenantId, idemKey, pathname, 201, payload);
    }
    sendJson(res, 201, payload);
    return true;
  }

  const policyMatch = /^\/api\/v1\/policies\/([^/]+)$/.exec(pathname);
  if (policyMatch?.[1]) {
    const policyId = decodeURIComponent(policyMatch[1]);
    if (method === "PATCH") {
      requirePermission(auth, "policies:write");
      const body = parseWithSchema(updatePolicySchema, await readJsonBody(req));
      const updated = repo.updatePolicy(auth.tenantId, policyId, body);
      if (!updated) throw new HttpError(404, "NOT_FOUND", "Policy not found.");
      repo.appendAudit({
        tenantId: auth.tenantId,
        actorEmail: auth.actorEmail,
        actorRole: auth.role,
        action: "policy.updated",
        resourceType: "policy",
        resourceId: updated.id,
        summary: `Updated policy "${updated.name}" (enabled=${updated.enabled})`,
      });
      sendJson(res, 200, { policy: updated });
      return true;
    }
    if (method === "DELETE") {
      requirePermission(auth, "policies:write");
      const removed = repo.deletePolicy(auth.tenantId, policyId);
      if (!removed) throw new HttpError(404, "NOT_FOUND", "Policy not found.");
      repo.appendAudit({
        tenantId: auth.tenantId,
        actorEmail: auth.actorEmail,
        actorRole: auth.role,
        action: "policy.deleted",
        resourceType: "policy",
        resourceId: policyId,
        summary: `Deleted policy ${policyId}`,
      });
      sendJson(res, 200, { deleted: true });
      return true;
    }
  }

  // --- HITL Approvals ---
  if (method === "GET" && pathname === "/api/v1/approvals") {
    requirePermission(auth, "approvals:read");
    const status = url.searchParams.get("status") ?? undefined;
    sendJson(res, 200, { approvals: repo.listApprovals(auth.tenantId, status) });
    return true;
  }

  const approveMatch = /^\/api\/v1\/approvals\/([^/]+)\/(approve|reject)$/.exec(pathname);
  if (method === "POST" && approveMatch?.[1] && approveMatch[2]) {
    requirePermission(auth, "approvals:decide");
    const idemKey = getIdempotencyKey(req);
    if (idemKey) {
      const cached = repo.getIdempotentResponse(auth.tenantId, idemKey, pathname);
      if (cached) {
        res.setHeader("X-Idempotent-Replay", "true");
        sendJson(res, cached.statusCode, cached.body);
        return true;
      }
    }
    const id = decodeURIComponent(approveMatch[1]);
    const decision = approveMatch[2];
    const body = parseWithSchema(approvalDecisionSchema, await readJsonBody(req));
    const existing = repo.getApprovalById(auth.tenantId, id);
    if (!existing) throw new HttpError(404, "NOT_FOUND", "Approval request not found.");

    const now = new Date().toISOString();
    if (decision === "reject") {
      assertApprovalTransition(existing.status, "rejected");
      const updated = repo.updateApprovalStatus(auth.tenantId, id, {
        status: "rejected",
        reviewerEmail: auth.actorEmail,
        reviewNote: body.note,
        reviewedAt: now,
      });
      repo.appendAudit({
        tenantId: auth.tenantId,
        actorEmail: auth.actorEmail,
        actorRole: auth.role,
        action: "approval.rejected",
        resourceType: "approval",
        resourceId: id,
        summary: `Rejected ${existing.serverName}.${existing.toolName}: ${body.note}`,
      });
      await ctx.emitWebhookEvent(auth.tenantId, "approval.rejected", {
        approvalId: id,
        reviewer: auth.actorEmail,
        tool: existing.toolName,
      });
      const payload = { approval: updated };
      if (idemKey) repo.saveIdempotentResponse(auth.tenantId, idemKey, pathname, 200, payload);
      sendJson(res, 200, payload);
      return true;
    }

    assertApprovalTransition(existing.status, "approved");
    repo.updateApprovalStatus(auth.tenantId, id, {
      status: "approved",
      reviewerEmail: auth.actorEmail,
      reviewNote: body.note,
      reviewedAt: now,
    });
    const execResult = executeSandboxTool(
      existing.serverName,
      existing.toolName,
      existing.redactedArgs,
    );
    assertApprovalTransition("approved", "executed");
    const executed = repo.updateApprovalStatus(auth.tenantId, id, {
      status: "executed",
      executionResult: execResult,
      executedAt: new Date().toISOString(),
    });
    repo.appendAudit({
      tenantId: auth.tenantId,
      actorEmail: auth.actorEmail,
      actorRole: auth.role,
      action: "approval.approved_and_executed",
      resourceType: "approval",
      resourceId: id,
      summary: `Approved & executed ${existing.serverName}.${existing.toolName}: ${body.note}`,
    });
    await ctx.emitWebhookEvent(auth.tenantId, "approval.executed", {
      approvalId: id,
      reviewer: auth.actorEmail,
      tool: existing.toolName,
    });
    const payload = { approval: executed };
    if (idemKey) repo.saveIdempotentResponse(auth.tenantId, idemKey, pathname, 200, payload);
    sendJson(res, 200, payload);
    return true;
  }

  // --- Members & RBAC Matrix ---
  if (method === "GET" && pathname === "/api/v1/members") {
    requirePermission(auth, "members:read");
    sendJson(res, 200, {
      members: repo.listMembers(auth.tenantId),
      roles: ALL_ROLES,
      rbacMatrix: getRoleMatrix(),
    });
    return true;
  }

  if (method === "POST" && pathname === "/api/v1/members") {
    requirePermission(auth, "members:write");
    const body = parseWithSchema(createMemberSchema, await readJsonBody(req));
    const member = repo.createUser({
      tenantId: auth.tenantId,
      email: body.email,
      fullName: body.fullName,
      passwordHash: hashPassword(body.password),
      role: body.role,
    });
    repo.appendAudit({
      tenantId: auth.tenantId,
      actorEmail: auth.actorEmail,
      actorRole: auth.role,
      action: "member.created",
      resourceType: "user",
      resourceId: member.id,
      summary: `Added member ${member.email} with role ${member.role}`,
    });
    sendJson(res, 201, { member });
    return true;
  }

  const memberMatch = /^\/api\/v1\/members\/([^/]+)$/.exec(pathname);
  if (method === "PATCH" && memberMatch?.[1]) {
    requirePermission(auth, "members:write");
    const id = decodeURIComponent(memberMatch[1]);
    const body = parseWithSchema(updateMemberSchema, await readJsonBody(req));
    const current = repo.getUserById(auth.tenantId, id);
    if (!current) throw new HttpError(404, "NOT_FOUND", "Member not found.");
    const isDemotingOrDisablingOwner =
      current.role === "owner" &&
      current.status === "active" &&
      ((body.role !== undefined && body.role !== "owner") || body.status === "disabled");
    if (isDemotingOrDisablingOwner) {
      const activeOwners = repo
        .listMembers(auth.tenantId)
        .filter((m) => m.role === "owner" && m.status === "active");
      if (activeOwners.length <= 1) {
        throw new HttpError(
          409,
          "LAST_OWNER_PROTECTED",
          "Cannot demote or disable the last active workspace owner.",
        );
      }
    }
    const member = repo.updateMember(auth.tenantId, id, body);
    if (!member) throw new HttpError(404, "NOT_FOUND", "Member not found.");
    repo.appendAudit({
      tenantId: auth.tenantId,
      actorEmail: auth.actorEmail,
      actorRole: auth.role,
      action: "member.updated",
      resourceType: "user",
      resourceId: id,
      summary: `Updated member ${member.email} (role=${member.role}, status=${member.status})`,
    });
    sendJson(res, 200, { member });
    return true;
  }

  // --- API Keys ---
  if (method === "GET" && pathname === "/api/v1/api-keys") {
    requirePermission(auth, "api_keys:read");
    sendJson(res, 200, { apiKeys: repo.listApiKeys(auth.tenantId) });
    return true;
  }

  if (method === "POST" && pathname === "/api/v1/api-keys") {
    requirePermission(auth, "api_keys:write");
    const body = parseWithSchema(createApiKeySchema, await readJsonBody(req));
    const { rawKey, prefix, keyHash } = generateApiKey();
    const expiresAt = body.expiresInDays
      ? new Date(Date.now() + body.expiresInDays * 86400_000).toISOString()
      : null;
    const record = repo.createApiKey({
      tenantId: auth.tenantId,
      name: body.name,
      prefix,
      keyHash,
      scopes: body.scopes,
      role: body.role,
      createdBy: auth.authType === "session" ? auth.actorId : null,
      expiresAt,
    });
    repo.appendAudit({
      tenantId: auth.tenantId,
      actorEmail: auth.actorEmail,
      actorRole: auth.role,
      action: "api_key.created",
      resourceType: "api_key",
      resourceId: record.id,
      summary: `Issued API key "${record.name}" (${prefix}...)`,
    });
    const { keyHash: _h, ...pub } = record;
    sendJson(res, 201, { apiKey: pub, rawKey });
    return true;
  }

  const keyRevokeMatch = /^\/api\/v1\/api-keys\/([^/]+)\/revoke$/.exec(pathname);
  if (method === "POST" && keyRevokeMatch?.[1]) {
    requirePermission(auth, "api_keys:write");
    const id = decodeURIComponent(keyRevokeMatch[1]);
    const ok = repo.revokeApiKey(auth.tenantId, id);
    if (!ok) throw new HttpError(404, "NOT_FOUND", "API key not found or already revoked.");
    repo.appendAudit({
      tenantId: auth.tenantId,
      actorEmail: auth.actorEmail,
      actorRole: auth.role,
      action: "api_key.revoked",
      resourceType: "api_key",
      resourceId: id,
      summary: `Revoked API key ${id}`,
    });
    sendJson(res, 200, { revoked: true });
    return true;
  }

  return false;
}
