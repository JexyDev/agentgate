import { encryptSecret, maskSecret } from "../../core/crypto.js";
import { scanAndRedact } from "../../core/dlp.js";
import { assertAgentTransition } from "../../core/state-machine.js";
import { forwardToHttpMcpServer } from "../../mcp/http-proxy.js";
import {
  createAgentSchema,
  createServerSchema,
  createVaultSecretSchema,
  proxyCallSchema,
  rotateVaultSecretSchema,
  updateServerStatusSchema,
} from "../../shared/schemas.js";
import { requirePermission } from "../auth-middleware.js";
import { HttpError, parseWithSchema, readJsonBody, sendJson } from "../http-utils.js";
import type { RouteContext } from "./context.js";

export async function handleRegistryRoutes(ctx: RouteContext): Promise<boolean> {
  const { req, res, pathname, method, auth, repo, gateway, vaultKey } = ctx;

  // --- MCP Servers ---
  if (method === "GET" && pathname === "/api/v1/servers") {
    requirePermission(auth, "servers:read");
    sendJson(res, 200, { servers: repo.listServers(auth.tenantId) });
    return true;
  }

  if (method === "POST" && pathname === "/api/v1/servers") {
    requirePermission(auth, "servers:write");
    const body = parseWithSchema(createServerSchema, await readJsonBody(req));
    const server = repo.createServer({ tenantId: auth.tenantId, ...body });
    repo.appendAudit({
      tenantId: auth.tenantId,
      actorEmail: auth.actorEmail,
      actorRole: auth.role,
      action: "server.registered",
      resourceType: "mcp_server",
      resourceId: server.id,
      summary: `Registered MCP server "${server.name}" (${server.tools.length} tool(s))`,
    });
    sendJson(res, 201, { server });
    return true;
  }

  const serverStatusMatch = /^\/api\/v1\/servers\/([^/]+)$/.exec(pathname);
  if (method === "PATCH" && serverStatusMatch?.[1]) {
    requirePermission(auth, "servers:write");
    const serverId = decodeURIComponent(serverStatusMatch[1]);
    const body = parseWithSchema(updateServerStatusSchema, await readJsonBody(req));
    const updated = repo.setServerStatus(auth.tenantId, serverId, body.status);
    if (!updated) throw new HttpError(404, "NOT_FOUND", "MCP server not found.");
    repo.appendAudit({
      tenantId: auth.tenantId,
      actorEmail: auth.actorEmail,
      actorRole: auth.role,
      action: "server.status_updated",
      resourceType: "mcp_server",
      resourceId: serverId,
      summary: `Set MCP server "${updated.name}" status to ${updated.status}`,
    });
    sendJson(res, 200, { server: updated });
    return true;
  }

  const proxyMatch = /^\/api\/v1\/servers\/([^/]+)\/proxy-call$/.exec(pathname);
  if (method === "POST" && proxyMatch?.[1]) {
    requirePermission(auth, "mcp:invoke");
    const serverId = decodeURIComponent(proxyMatch[1]);
    const server = repo.getServerById(auth.tenantId, serverId);
    if (!server) throw new HttpError(404, "NOT_FOUND", "MCP server not found.");
    if (server.transport !== "http") {
      throw new HttpError(
        400,
        "UNSUPPORTED_TRANSPORT",
        "proxy-call requires an HTTP transport MCP server.",
      );
    }
    const body = parseWithSchema(proxyCallSchema, await readJsonBody(req));
    const vaultSecret = body.vaultSecretId
      ? repo.getVaultSecretById(auth.tenantId, body.vaultSecretId)
      : null;
    if (body.vaultSecretId && !vaultSecret) {
      throw new HttpError(404, "NOT_FOUND", "Referenced vault secret not found.");
    }
    if (vaultSecret && vaultSecret.status !== "active") {
      throw new HttpError(
        409,
        "SECRET_REVOKED",
        `Vault secret "${vaultSecret.name}" is revoked and cannot be injected.`,
      );
    }
    const gate = gateway.invoke({
      tenantId: auth.tenantId,
      agentName: body.agentName,
      serverName: server.name,
      toolName: body.toolName,
      arguments: body.arguments,
      actorEmail: auth.actorEmail,
      actorRole: auth.role,
      dryRun: false,
    });
    if (gate.decision !== "ALLOW" && gate.decision !== "REDACT") {
      sendJson(res, gate.decision === "RATE_LIMITED" ? 429 : 403, {
        error: { code: `POLICY_${gate.decision}`, message: gate.trace.reason },
        decision: gate.decision,
        riskScore: gate.trace.riskScore,
        traceId: gate.trace.traceId,
      });
      return true;
    }
    const upstream = await forwardToHttpMcpServer({
      endpoint: server.endpoint,
      toolName: body.toolName,
      args: gate.trace.redactedArgs,
      vaultSecret,
      vaultKey,
      allowPrivate: ctx.webhookAllowPrivate,
      fetchImpl: ctx.webhookFetchImpl,
    });
    const redactedUpstream = scanAndRedact(upstream.result).redacted;
    repo.appendAudit({
      tenantId: auth.tenantId,
      actorEmail: auth.actorEmail,
      actorRole: auth.role,
      action: "mcp.http_proxy_call",
      resourceType: "mcp_server",
      resourceId: server.id,
      summary: `Proxied ${server.name}.${body.toolName} (ok=${upstream.ok}, secret=${upstream.injectedSecretName ?? "none"})`,
    });
    sendJson(res, upstream.ok ? 200 : 502, {
      decision: gate.decision,
      upstream: redactedUpstream,
      attempts: upstream.attempts,
      statusCode: upstream.statusCode,
    });
    return true;
  }

  // --- Agents ---
  if (method === "GET" && pathname === "/api/v1/agents") {
    requirePermission(auth, "agents:read");
    sendJson(res, 200, { agents: repo.listAgents(auth.tenantId) });
    return true;
  }

  if (method === "POST" && pathname === "/api/v1/agents") {
    requirePermission(auth, "agents:write");
    const body = parseWithSchema(createAgentSchema, await readJsonBody(req));
    const agent = repo.createAgent({ tenantId: auth.tenantId, ...body });
    repo.appendAudit({
      tenantId: auth.tenantId,
      actorEmail: auth.actorEmail,
      actorRole: auth.role,
      action: "agent.registered",
      resourceType: "agent",
      resourceId: agent.id,
      summary: `Registered agent "${agent.name}" (${agent.rateLimitRpm} RPM)`,
    });
    sendJson(res, 201, { agent });
    return true;
  }

  const agentActionMatch = /^\/api\/v1\/agents\/([^/]+)\/(quarantine|restore)$/.exec(pathname);
  if (method === "POST" && agentActionMatch?.[1] && agentActionMatch[2]) {
    requirePermission(auth, "agents:quarantine");
    const id = decodeURIComponent(agentActionMatch[1]);
    const action = agentActionMatch[2];
    const existing = repo.getAgentById(auth.tenantId, id);
    if (!existing) throw new HttpError(404, "NOT_FOUND", "Agent not found.");
    const target = action === "quarantine" ? "quarantined" : "active";
    assertAgentTransition(existing.status, target);
    const updated = repo.setAgentStatus(auth.tenantId, id, target);
    repo.appendAudit({
      tenantId: auth.tenantId,
      actorEmail: auth.actorEmail,
      actorRole: auth.role,
      action: `agent.${target}`,
      resourceType: "agent",
      resourceId: id,
      summary: `Transitioned agent "${existing.name}" to ${target}`,
    });
    if (target === "quarantined") {
      await ctx.emitWebhookEvent(auth.tenantId, "agent.quarantined", {
        agentId: id,
        agentName: existing.name,
        actor: auth.actorEmail,
      });
    }
    sendJson(res, 200, { agent: updated });
    return true;
  }

  // --- Vault Secrets ---
  if (method === "GET" && pathname === "/api/v1/vault") {
    requirePermission(auth, "vault:read");
    sendJson(res, 200, { secrets: repo.listVaultSecrets(auth.tenantId) });
    return true;
  }

  if (method === "POST" && pathname === "/api/v1/vault") {
    requirePermission(auth, "vault:write");
    const body = parseWithSchema(createVaultSecretSchema, await readJsonBody(req));
    const enc = encryptSecret(body.value, vaultKey);
    const secret = repo.createVaultSecret({
      tenantId: auth.tenantId,
      name: body.name,
      targetServerId: body.targetServerId ?? null,
      maskedPreview: maskSecret(body.value),
      ciphertext: enc.ciphertext,
      iv: enc.iv,
      authTag: enc.authTag,
      createdBy: auth.actorEmail,
    });
    repo.appendAudit({
      tenantId: auth.tenantId,
      actorEmail: auth.actorEmail,
      actorRole: auth.role,
      action: "vault.secret.created",
      resourceType: "vault_secret",
      resourceId: secret.id,
      summary: `Encrypted secret "${secret.name}" (v1) using AES-256-GCM`,
    });
    sendJson(res, 201, { secret });
    return true;
  }

  const vaultMatch = /^\/api\/v1\/vault\/([^/]+)\/(rotate|revoke)$/.exec(pathname);
  if (method === "POST" && vaultMatch?.[1] && vaultMatch[2]) {
    requirePermission(auth, "vault:write");
    const id = decodeURIComponent(vaultMatch[1]);
    const action = vaultMatch[2];
    if (action === "revoke") {
      const revoked = repo.revokeVaultSecret(auth.tenantId, id);
      if (!revoked) throw new HttpError(404, "NOT_FOUND", "Secret not found.");
      repo.appendAudit({
        tenantId: auth.tenantId,
        actorEmail: auth.actorEmail,
        actorRole: auth.role,
        action: "vault.secret.revoked",
        resourceType: "vault_secret",
        resourceId: id,
        summary: `Revoked secret "${revoked.name}"`,
      });
      sendJson(res, 200, { secret: revoked });
      return true;
    }
    const body = parseWithSchema(rotateVaultSecretSchema, await readJsonBody(req));
    const enc = encryptSecret(body.value, vaultKey);
    const rotated = repo.rotateVaultSecret(auth.tenantId, id, {
      maskedPreview: maskSecret(body.value),
      ciphertext: enc.ciphertext,
      iv: enc.iv,
      authTag: enc.authTag,
    });
    if (!rotated) throw new HttpError(404, "NOT_FOUND", "Secret not found.");
    repo.appendAudit({
      tenantId: auth.tenantId,
      actorEmail: auth.actorEmail,
      actorRole: auth.role,
      action: "vault.secret.rotated",
      resourceType: "vault_secret",
      resourceId: id,
      summary: `Rotated secret "${rotated.name}" to v${rotated.version}`,
    });
    sendJson(res, 200, { secret: rotated });
    return true;
  }

  return false;
}
