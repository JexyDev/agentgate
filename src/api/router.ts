import fs from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import path from "node:path";
import {
  deriveVaultKey,
  encryptSecret,
  generateApiKey,
  hashPassword,
  maskSecret,
  sha256Hex,
  signSessionToken,
  verifyPassword,
} from "../core/crypto.js";
import { toSafeCsv } from "../core/csv.js";
import { assertAgentTransition, assertApprovalTransition } from "../core/state-machine.js";
import { canReplayDelivery, dispatchSignedWebhook } from "../core/webhooks.js";
import type { AgentGateRepository } from "../db/repository.js";
import { DEMO_PASSWORD, DEMO_USERS } from "../db/seed.js";
import type { McpGateway } from "../mcp/gateway.js";
import { forwardToHttpMcpServer } from "../mcp/http-proxy.js";
import { executeSandboxTool } from "../mcp/upstream-registry.js";
import { scanAndRedact } from "../core/dlp.js";
import { ALL_ROLES, getRoleMatrix } from "../shared/rbac.js";
import { APP_VERSION } from "../shared/version.js";
import {
  approvalDecisionSchema,
  createAgentSchema,
  createApiKeySchema,
  createMemberSchema,
  createPolicySchema,
  createServerSchema,
  createVaultSecretSchema,
  createWebhookSchema,
  jsonRpcRequestSchema,
  loginSchema,
  proxyCallSchema,
  rotateVaultSecretSchema,
  simulateInvocationSchema,
  updateMemberSchema,
  updatePolicySchema,
  updateServerStatusSchema,
} from "../shared/schemas.js";
import { authenticateRequest, requirePermission } from "./auth-middleware.js";
import {
  HttpError,
  applySecurityHeaders,
  parsePositiveIntParam,
  parseWithSchema,
  readJsonBody,
  sendError,
  sendJson,
} from "./http-utils.js";
import { renderPrometheusMetrics } from "./metrics.js";
import { buildOpenApiSpec } from "./openapi.js";

export interface RouterDeps {
  repo: AgentGateRepository;
  gateway: McpGateway;
  sessionSecret: string;
  vaultKeyRaw: string;
  allowedOrigins: string[];
  staticDir: string;
  seedDemo: boolean;
  webhookAllowPrivate?: boolean;
  webhookFetchImpl?: typeof fetch;
}

const MIME_MAP: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".json": "application/json; charset=utf-8",
  ".woff2": "font/woff2",
};

export function createRequestHandler(deps: RouterDeps) {
  const vaultKey = deriveVaultKey(deps.vaultKeyRaw);

  async function emitWebhookEvent(
    tenantId: string,
    eventType: string,
    payload: Record<string, unknown>,
  ): Promise<void> {
    const endpoints = deps.repo
      .listRawWebhookEndpoints(tenantId)
      .filter((e) => e.events.includes(eventType));
    for (const ep of endpoints) {
      const outcome = await dispatchSignedWebhook(ep, eventType, payload, vaultKey, {
        allowPrivate: deps.webhookAllowPrivate ?? false,
        fetchImpl: deps.webhookFetchImpl,
        timeoutMs: 2500,
      });
      deps.repo.insertWebhookDelivery({
        tenantId,
        endpointId: ep.id,
        eventType,
        payload,
        signature: outcome.signature,
        status: outcome.status,
        attempts: outcome.attempts,
        lastStatusCode: outcome.lastStatusCode,
        lastError: outcome.lastError,
        nextRetryAt: outcome.nextRetryAt,
        deliveredAt: outcome.deliveredAt,
      });
    }
  }

  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const origin = req.headers.origin;
    applySecurityHeaders(res, origin, deps.allowedOrigins);

    if (req.method === "OPTIONS") {
      res.statusCode = 204;
      res.end();
      return;
    }

    const url = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);
    const pathname = url.pathname;
    const method = req.method ?? "GET";

    try {
      // --- Health, Readiness, Metrics, OpenAPI ---
      if (method === "GET" && pathname === "/health") {
        sendJson(res, 200, { status: "ok", service: "agentgate", version: APP_VERSION });
        return;
      }

      if (method === "GET" && pathname === "/ready") {
        const tenants = deps.repo.listTenants();
        sendJson(res, 200, { status: "ready", tenants: tenants.length });
        return;
      }

      if (method === "GET" && pathname === "/metrics") {
        res.statusCode = 200;
        res.setHeader("Content-Type", "text/plain; version=0.0.4; charset=utf-8");
        res.end(renderPrometheusMetrics(deps.repo));
        return;
      }

      if (method === "GET" && pathname === "/api/v1/openapi.json") {
        sendJson(res, 200, buildOpenApiSpec());
        return;
      }

      // --- Public Auth Metadata (only exposes demo list when AGENTGATE_SEED_DEMO=true) ---
      if (method === "GET" && pathname === "/api/v1/auth/demo-info") {
        sendJson(res, 200, {
          demoEnabled: deps.seedDemo,
          accounts: deps.seedDemo
            ? DEMO_USERS.map((u) => ({ email: u.email, fullName: u.fullName, role: u.role }))
            : [],
          passwordHint: deps.seedDemo ? DEMO_PASSWORD : null,
        });
        return;
      }

      // --- Login ---
      if (method === "POST" && pathname === "/api/v1/auth/login") {
        const body = parseWithSchema(loginSchema, await readJsonBody(req));
        const tenant = body.tenantSlug ? deps.repo.getTenantBySlug(body.tenantSlug) : null;
        const user = deps.repo.findUserByEmail(body.email, tenant?.id);
        if (
          !user ||
          user.status !== "active" ||
          !verifyPassword(body.password, user.passwordHash)
        ) {
          throw new HttpError(401, "INVALID_CREDENTIALS", "Email or password is invalid.");
        }
        deps.repo.updateUserLogin(user.id);
        const token = signSessionToken(
          {
            sub: user.id,
            tenantId: user.tenantId,
            email: user.email,
            role: user.role,
            exp: Date.now() + 12 * 3600_000,
          },
          deps.sessionSecret,
        );
        const userTenant = deps.repo.getTenantById(user.tenantId);
        deps.repo.appendAudit({
          tenantId: user.tenantId,
          actorEmail: user.email,
          actorRole: user.role,
          action: "auth.login",
          resourceType: "user",
          resourceId: user.id,
          summary: `User ${user.email} signed in`,
        });
        sendJson(res, 200, {
          token,
          user: {
            id: user.id,
            email: user.email,
            fullName: user.fullName,
            role: user.role,
            tenantId: user.tenantId,
          },
          tenant: userTenant,
        });
        return;
      }

      // --- MCP JSON-RPC Gateway ---
      if (method === "POST" && pathname === "/mcp") {
        const auth = authenticateRequest(req, deps.repo, deps.sessionSecret);
        requirePermission(auth, "mcp:invoke");
        const rpc = parseWithSchema(jsonRpcRequestSchema, await readJsonBody(req));
        const response = deps.gateway.handleJsonRpc(auth.tenantId, auth.actorEmail, auth.role, rpc);
        sendJson(res, 200, response);
        return;
      }

      // --- Protected API v1 ---
      if (pathname.startsWith("/api/v1/")) {
        const auth = authenticateRequest(req, deps.repo, deps.sessionSecret);

        if (method === "GET" && pathname === "/api/v1/auth/me") {
          const tenant = deps.repo.getTenantById(auth.tenantId);
          const user =
            auth.authType === "session" ? deps.repo.getUserById(auth.tenantId, auth.actorId) : null;
          sendJson(res, 200, {
            auth: {
              actorId: auth.actorId,
              email: auth.actorEmail,
              fullName: user?.fullName ?? auth.actorEmail,
              role: auth.role,
              authType: auth.authType,
            },
            tenant,
          });
          return;
        }

        if (method === "GET" && pathname === "/api/v1/dashboard/overview") {
          requirePermission(auth, "dashboard:read");
          sendJson(res, 200, deps.repo.getOverview(auth.tenantId));
          return;
        }

        // --- Traces ---
        if (method === "GET" && pathname === "/api/v1/traces") {
          requirePermission(auth, "traces:read");
          const minRiskParam = url.searchParams.get("minRisk");
          const parsedMinRisk =
            minRiskParam !== null && minRiskParam.trim() !== "" ? Number(minRiskParam) : undefined;
          const traces = deps.repo.listTraces(auth.tenantId, {
            decision: url.searchParams.get("decision") ?? undefined,
            agentName: url.searchParams.get("agent") ?? undefined,
            search: url.searchParams.get("search") ?? undefined,
            minRisk:
              parsedMinRisk !== undefined && Number.isFinite(parsedMinRisk)
                ? parsedMinRisk
                : undefined,
            limit: parsePositiveIntParam(url.searchParams.get("limit"), 100, 200),
          });
          sendJson(res, 200, { traces });
          return;
        }

        const traceMatch = /^\/api\/v1\/traces\/([^/]+)$/.exec(pathname);
        if (method === "GET" && traceMatch?.[1]) {
          requirePermission(auth, "traces:read");
          const trace = deps.repo.getTraceById(auth.tenantId, decodeURIComponent(traceMatch[1]));
          if (!trace) throw new HttpError(404, "NOT_FOUND", "Trace not found.");
          sendJson(res, 200, { trace });
          return;
        }

        // --- Simulator ---
        if (method === "POST" && pathname === "/api/v1/simulator/evaluate") {
          requirePermission(auth, "simulator:run");
          const body = parseWithSchema(simulateInvocationSchema, await readJsonBody(req));
          const outcome = deps.gateway.invoke({
            tenantId: auth.tenantId,
            agentName: body.agentName,
            serverName: body.serverName,
            toolName: body.toolName,
            arguments: body.arguments,
            actorEmail: auth.actorEmail,
            actorRole: auth.role,
            dryRun: body.dryRun,
          });
          if (!body.dryRun && outcome.decision === "DENY") {
            await emitWebhookEvent(auth.tenantId, "policy.denied", {
              traceId: outcome.trace.traceId,
              agent: body.agentName,
              server: body.serverName,
              tool: body.toolName,
              riskScore: outcome.trace.riskScore,
            });
          }
          if (!body.dryRun && outcome.approval) {
            await emitWebhookEvent(auth.tenantId, "approval.created", {
              approvalId: outcome.approval.id,
              agent: body.agentName,
              server: body.serverName,
              tool: body.toolName,
              riskScore: outcome.trace.riskScore,
            });
          }
          sendJson(res, 200, outcome);
          return;
        }

        // --- Policies ---
        if (method === "GET" && pathname === "/api/v1/policies") {
          requirePermission(auth, "policies:read");
          sendJson(res, 200, { policies: deps.repo.listPolicies(auth.tenantId) });
          return;
        }

        if (method === "POST" && pathname === "/api/v1/policies") {
          requirePermission(auth, "policies:write");
          const body = parseWithSchema(createPolicySchema, await readJsonBody(req));
          const policy = deps.repo.createPolicy({
            tenantId: auth.tenantId,
            ...body,
            createdBy: auth.actorEmail,
          });
          deps.repo.appendAudit({
            tenantId: auth.tenantId,
            actorEmail: auth.actorEmail,
            actorRole: auth.role,
            action: "policy.created",
            resourceType: "policy",
            resourceId: policy.id,
            summary: `Created policy "${policy.name}" (${policy.action}, priority ${policy.priority})`,
          });
          sendJson(res, 201, { policy });
          return;
        }

        const policyMatch = /^\/api\/v1\/policies\/([^/]+)$/.exec(pathname);
        if (policyMatch?.[1]) {
          const policyId = decodeURIComponent(policyMatch[1]);
          if (method === "PATCH") {
            requirePermission(auth, "policies:write");
            const body = parseWithSchema(updatePolicySchema, await readJsonBody(req));
            const updated = deps.repo.updatePolicy(auth.tenantId, policyId, body);
            if (!updated) throw new HttpError(404, "NOT_FOUND", "Policy not found.");
            deps.repo.appendAudit({
              tenantId: auth.tenantId,
              actorEmail: auth.actorEmail,
              actorRole: auth.role,
              action: "policy.updated",
              resourceType: "policy",
              resourceId: updated.id,
              summary: `Updated policy "${updated.name}" (enabled=${updated.enabled})`,
            });
            sendJson(res, 200, { policy: updated });
            return;
          }
          if (method === "DELETE") {
            requirePermission(auth, "policies:write");
            const removed = deps.repo.deletePolicy(auth.tenantId, policyId);
            if (!removed) throw new HttpError(404, "NOT_FOUND", "Policy not found.");
            deps.repo.appendAudit({
              tenantId: auth.tenantId,
              actorEmail: auth.actorEmail,
              actorRole: auth.role,
              action: "policy.deleted",
              resourceType: "policy",
              resourceId: policyId,
              summary: `Deleted policy ${policyId}`,
            });
            sendJson(res, 200, { deleted: true });
            return;
          }
        }

        // --- HITL Approvals ---
        if (method === "GET" && pathname === "/api/v1/approvals") {
          requirePermission(auth, "approvals:read");
          const status = url.searchParams.get("status") ?? undefined;
          sendJson(res, 200, { approvals: deps.repo.listApprovals(auth.tenantId, status) });
          return;
        }

        const approveMatch = /^\/api\/v1\/approvals\/([^/]+)\/(approve|reject)$/.exec(pathname);
        if (method === "POST" && approveMatch?.[1] && approveMatch[2]) {
          requirePermission(auth, "approvals:decide");
          const id = decodeURIComponent(approveMatch[1]);
          const decision = approveMatch[2];
          const body = parseWithSchema(approvalDecisionSchema, await readJsonBody(req));
          const existing = deps.repo.getApprovalById(auth.tenantId, id);
          if (!existing) throw new HttpError(404, "NOT_FOUND", "Approval request not found.");

          const now = new Date().toISOString();
          if (decision === "reject") {
            assertApprovalTransition(existing.status, "rejected");
            const updated = deps.repo.updateApprovalStatus(auth.tenantId, id, {
              status: "rejected",
              reviewerEmail: auth.actorEmail,
              reviewNote: body.note,
              reviewedAt: now,
            });
            deps.repo.appendAudit({
              tenantId: auth.tenantId,
              actorEmail: auth.actorEmail,
              actorRole: auth.role,
              action: "approval.rejected",
              resourceType: "approval",
              resourceId: id,
              summary: `Rejected ${existing.serverName}.${existing.toolName}: ${body.note}`,
            });
            await emitWebhookEvent(auth.tenantId, "approval.rejected", {
              approvalId: id,
              reviewer: auth.actorEmail,
              tool: existing.toolName,
            });
            sendJson(res, 200, { approval: updated });
            return;
          }

          assertApprovalTransition(existing.status, "approved");
          deps.repo.updateApprovalStatus(auth.tenantId, id, {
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
          const executed = deps.repo.updateApprovalStatus(auth.tenantId, id, {
            status: "executed",
            executionResult: execResult,
            executedAt: new Date().toISOString(),
          });
          deps.repo.appendAudit({
            tenantId: auth.tenantId,
            actorEmail: auth.actorEmail,
            actorRole: auth.role,
            action: "approval.approved_and_executed",
            resourceType: "approval",
            resourceId: id,
            summary: `Approved & executed ${existing.serverName}.${existing.toolName}: ${body.note}`,
          });
          await emitWebhookEvent(auth.tenantId, "approval.executed", {
            approvalId: id,
            reviewer: auth.actorEmail,
            tool: existing.toolName,
          });
          sendJson(res, 200, { approval: executed });
          return;
        }

        // --- MCP Servers ---
        if (method === "GET" && pathname === "/api/v1/servers") {
          requirePermission(auth, "servers:read");
          sendJson(res, 200, { servers: deps.repo.listServers(auth.tenantId) });
          return;
        }

        if (method === "POST" && pathname === "/api/v1/servers") {
          requirePermission(auth, "servers:write");
          const body = parseWithSchema(createServerSchema, await readJsonBody(req));
          const server = deps.repo.createServer({ tenantId: auth.tenantId, ...body });
          deps.repo.appendAudit({
            tenantId: auth.tenantId,
            actorEmail: auth.actorEmail,
            actorRole: auth.role,
            action: "server.registered",
            resourceType: "mcp_server",
            resourceId: server.id,
            summary: `Registered MCP server "${server.name}" (${server.tools.length} tool(s))`,
          });
          sendJson(res, 201, { server });
          return;
        }

        const serverStatusMatch = /^\/api\/v1\/servers\/([^/]+)$/.exec(pathname);
        if (method === "PATCH" && serverStatusMatch?.[1]) {
          requirePermission(auth, "servers:write");
          const serverId = decodeURIComponent(serverStatusMatch[1]);
          const body = parseWithSchema(updateServerStatusSchema, await readJsonBody(req));
          const updated = deps.repo.setServerStatus(auth.tenantId, serverId, body.status);
          if (!updated) throw new HttpError(404, "NOT_FOUND", "MCP server not found.");
          deps.repo.appendAudit({
            tenantId: auth.tenantId,
            actorEmail: auth.actorEmail,
            actorRole: auth.role,
            action: "server.status_updated",
            resourceType: "mcp_server",
            resourceId: serverId,
            summary: `Set MCP server "${updated.name}" status to ${updated.status}`,
          });
          sendJson(res, 200, { server: updated });
          return;
        }

        const proxyMatch = /^\/api\/v1\/servers\/([^/]+)\/proxy-call$/.exec(pathname);
        if (method === "POST" && proxyMatch?.[1]) {
          requirePermission(auth, "mcp:invoke");
          const serverId = decodeURIComponent(proxyMatch[1]);
          const server = deps.repo.getServerById(auth.tenantId, serverId);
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
            ? deps.repo.getVaultSecretById(auth.tenantId, body.vaultSecretId)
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
          const gate = deps.gateway.invoke({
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
              error: {
                code: `POLICY_${gate.decision}`,
                message: gate.trace.reason,
              },
              decision: gate.decision,
              riskScore: gate.trace.riskScore,
              traceId: gate.trace.traceId,
            });
            return;
          }
          const upstream = await forwardToHttpMcpServer({
            endpoint: server.endpoint,
            toolName: body.toolName,
            args: gate.trace.redactedArgs,
            vaultSecret,
            vaultKey,
            allowPrivate: deps.webhookAllowPrivate ?? false,
            fetchImpl: deps.webhookFetchImpl,
          });
          const redactedUpstream = scanAndRedact(upstream.result).redacted;
          deps.repo.appendAudit({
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
          return;
        }

        // --- Agents ---
        if (method === "GET" && pathname === "/api/v1/agents") {
          requirePermission(auth, "agents:read");
          sendJson(res, 200, { agents: deps.repo.listAgents(auth.tenantId) });
          return;
        }

        if (method === "POST" && pathname === "/api/v1/agents") {
          requirePermission(auth, "agents:write");
          const body = parseWithSchema(createAgentSchema, await readJsonBody(req));
          const agent = deps.repo.createAgent({ tenantId: auth.tenantId, ...body });
          deps.repo.appendAudit({
            tenantId: auth.tenantId,
            actorEmail: auth.actorEmail,
            actorRole: auth.role,
            action: "agent.registered",
            resourceType: "agent",
            resourceId: agent.id,
            summary: `Registered agent "${agent.name}" (${agent.rateLimitRpm} RPM)`,
          });
          sendJson(res, 201, { agent });
          return;
        }

        const agentActionMatch = /^\/api\/v1\/agents\/([^/]+)\/(quarantine|restore)$/.exec(
          pathname,
        );
        if (method === "POST" && agentActionMatch?.[1] && agentActionMatch[2]) {
          requirePermission(auth, "agents:quarantine");
          const id = decodeURIComponent(agentActionMatch[1]);
          const action = agentActionMatch[2];
          const existing = deps.repo.getAgentById(auth.tenantId, id);
          if (!existing) throw new HttpError(404, "NOT_FOUND", "Agent not found.");
          const target = action === "quarantine" ? "quarantined" : "active";
          assertAgentTransition(existing.status, target);
          const updated = deps.repo.setAgentStatus(auth.tenantId, id, target);
          deps.repo.appendAudit({
            tenantId: auth.tenantId,
            actorEmail: auth.actorEmail,
            actorRole: auth.role,
            action: `agent.${target}`,
            resourceType: "agent",
            resourceId: id,
            summary: `Transitioned agent "${existing.name}" to ${target}`,
          });
          if (target === "quarantined") {
            await emitWebhookEvent(auth.tenantId, "agent.quarantined", {
              agentId: id,
              agentName: existing.name,
              actor: auth.actorEmail,
            });
          }
          sendJson(res, 200, { agent: updated });
          return;
        }

        // --- Vault Secrets ---
        if (method === "GET" && pathname === "/api/v1/vault") {
          requirePermission(auth, "vault:read");
          sendJson(res, 200, { secrets: deps.repo.listVaultSecrets(auth.tenantId) });
          return;
        }

        if (method === "POST" && pathname === "/api/v1/vault") {
          requirePermission(auth, "vault:write");
          const body = parseWithSchema(createVaultSecretSchema, await readJsonBody(req));
          const enc = encryptSecret(body.value, vaultKey);
          const secret = deps.repo.createVaultSecret({
            tenantId: auth.tenantId,
            name: body.name,
            targetServerId: body.targetServerId ?? null,
            maskedPreview: maskSecret(body.value),
            ciphertext: enc.ciphertext,
            iv: enc.iv,
            authTag: enc.authTag,
            createdBy: auth.actorEmail,
          });
          deps.repo.appendAudit({
            tenantId: auth.tenantId,
            actorEmail: auth.actorEmail,
            actorRole: auth.role,
            action: "vault.secret.created",
            resourceType: "vault_secret",
            resourceId: secret.id,
            summary: `Encrypted secret "${secret.name}" (v1) using AES-256-GCM`,
          });
          sendJson(res, 201, { secret });
          return;
        }

        const vaultMatch = /^\/api\/v1\/vault\/([^/]+)\/(rotate|revoke)$/.exec(pathname);
        if (method === "POST" && vaultMatch?.[1] && vaultMatch[2]) {
          requirePermission(auth, "vault:write");
          const id = decodeURIComponent(vaultMatch[1]);
          const action = vaultMatch[2];
          if (action === "revoke") {
            const revoked = deps.repo.revokeVaultSecret(auth.tenantId, id);
            if (!revoked) throw new HttpError(404, "NOT_FOUND", "Secret not found.");
            deps.repo.appendAudit({
              tenantId: auth.tenantId,
              actorEmail: auth.actorEmail,
              actorRole: auth.role,
              action: "vault.secret.revoked",
              resourceType: "vault_secret",
              resourceId: id,
              summary: `Revoked secret "${revoked.name}"`,
            });
            sendJson(res, 200, { secret: revoked });
            return;
          }
          const body = parseWithSchema(rotateVaultSecretSchema, await readJsonBody(req));
          const enc = encryptSecret(body.value, vaultKey);
          const rotated = deps.repo.rotateVaultSecret(auth.tenantId, id, {
            maskedPreview: maskSecret(body.value),
            ciphertext: enc.ciphertext,
            iv: enc.iv,
            authTag: enc.authTag,
          });
          if (!rotated) throw new HttpError(404, "NOT_FOUND", "Secret not found.");
          deps.repo.appendAudit({
            tenantId: auth.tenantId,
            actorEmail: auth.actorEmail,
            actorRole: auth.role,
            action: "vault.secret.rotated",
            resourceType: "vault_secret",
            resourceId: id,
            summary: `Rotated secret "${rotated.name}" to v${rotated.version}`,
          });
          sendJson(res, 200, { secret: rotated });
          return;
        }

        // --- Webhooks & DLQ ---
        if (method === "GET" && pathname === "/api/v1/webhooks") {
          requirePermission(auth, "webhooks:read");
          sendJson(res, 200, {
            endpoints: deps.repo.listWebhookEndpoints(auth.tenantId),
            deliveries: deps.repo.listWebhookDeliveries(auth.tenantId, 50),
          });
          return;
        }

        if (method === "GET" && pathname === "/api/v1/webhooks/deliveries") {
          requirePermission(auth, "webhooks:read");
          sendJson(res, 200, {
            deliveries: deps.repo.listWebhookDeliveries(auth.tenantId, 100),
          });
          return;
        }

        if (method === "POST" && pathname === "/api/v1/webhooks") {
          requirePermission(auth, "webhooks:write");
          const body = parseWithSchema(createWebhookSchema, await readJsonBody(req));
          const rawSecret = body.signingSecret ?? `whsec_${generateApiKey().rawKey.slice(8)}`;
          const enc = encryptSecret(rawSecret, vaultKey);
          const endpoint = deps.repo.createWebhookEndpoint({
            tenantId: auth.tenantId,
            name: body.name,
            url: body.url,
            events: body.events,
            secretHash: sha256Hex(rawSecret),
            signingKeyCiphertext: enc.ciphertext,
            signingKeyIv: enc.iv,
            signingKeyTag: enc.authTag,
          });
          deps.repo.appendAudit({
            tenantId: auth.tenantId,
            actorEmail: auth.actorEmail,
            actorRole: auth.role,
            action: "webhook.created",
            resourceType: "webhook_endpoint",
            resourceId: endpoint.id,
            summary: `Created webhook "${endpoint.name}" for ${endpoint.events.join(", ")}`,
          });
          sendJson(res, 201, { endpoint, signingSecretPreview: maskSecret(rawSecret) });
          return;
        }

        const webhookDeleteMatch = /^\/api\/v1\/webhooks\/([^/]+)$/.exec(pathname);
        if (method === "DELETE" && webhookDeleteMatch?.[1]) {
          requirePermission(auth, "webhooks:write");
          const whId = decodeURIComponent(webhookDeleteMatch[1]);
          const deleted = deps.repo.deleteWebhookEndpoint(auth.tenantId, whId);
          if (!deleted) throw new HttpError(404, "NOT_FOUND", "Webhook endpoint not found.");
          deps.repo.appendAudit({
            tenantId: auth.tenantId,
            actorEmail: auth.actorEmail,
            actorRole: auth.role,
            action: "webhook.deleted",
            resourceType: "webhook_endpoint",
            resourceId: whId,
            summary: `Deleted webhook endpoint ${whId}`,
          });
          sendJson(res, 200, { deleted: true });
          return;
        }

        const replayMatch = /^\/api\/v1\/webhooks\/deliveries\/([^/]+)\/replay$/.exec(pathname);
        if (method === "POST" && replayMatch?.[1]) {
          requirePermission(auth, "webhooks:write");
          const delivId = decodeURIComponent(replayMatch[1]);
          const deliv = deps.repo.getWebhookDeliveryById(auth.tenantId, delivId);
          if (!deliv) throw new HttpError(404, "NOT_FOUND", "Webhook delivery not found.");
          if (!canReplayDelivery(deliv)) {
            throw new HttpError(
              409,
              "CANNOT_REPLAY",
              "Only retrying or DLQ deliveries can be replayed.",
            );
          }
          const endpoint = deps.repo.getWebhookEndpointById(auth.tenantId, deliv.endpointId);
          if (!endpoint) throw new HttpError(404, "NOT_FOUND", "Webhook endpoint not found.");
          const outcome = await dispatchSignedWebhook(
            endpoint,
            deliv.eventType,
            deliv.payload,
            vaultKey,
            {
              previousAttempts: deliv.attempts,
              allowPrivate: deps.webhookAllowPrivate ?? false,
              fetchImpl: deps.webhookFetchImpl,
              timeoutMs: 2500,
            },
          );
          const updated = deps.repo.updateWebhookDelivery(auth.tenantId, delivId, outcome);
          deps.repo.appendAudit({
            tenantId: auth.tenantId,
            actorEmail: auth.actorEmail,
            actorRole: auth.role,
            action: "webhook.replayed",
            resourceType: "webhook_delivery",
            resourceId: delivId,
            summary: `Replayed webhook delivery (${outcome.status})`,
          });
          sendJson(res, 200, { delivery: updated });
          return;
        }

        // --- Audit Logs ---
        if (method === "GET" && pathname === "/api/v1/audit") {
          requirePermission(auth, "audit:read");
          sendJson(res, 200, {
            entries: deps.repo.listAuditLogs(
              auth.tenantId,
              parsePositiveIntParam(url.searchParams.get("limit"), 100, 500),
            ),
            verification: deps.repo.verifyTenantAuditChain(auth.tenantId),
          });
          return;
        }

        if (method === "GET" && pathname === "/api/v1/audit/verify") {
          requirePermission(auth, "audit:verify");
          sendJson(res, 200, deps.repo.verifyTenantAuditChain(auth.tenantId));
          return;
        }

        if (method === "GET" && pathname === "/api/v1/audit/export") {
          requirePermission(auth, "audit:export");
          const format = url.searchParams.get("format") ?? "json";
          const entries = deps.repo.listAuditLogs(auth.tenantId, 500);
          if (format === "csv") {
            const csv = toSafeCsv(
              [
                "seq",
                "created_at",
                "actor_email",
                "actor_role",
                "action",
                "resource_type",
                "resource_id",
                "summary",
                "entry_hash",
              ],
              entries.map((e) => [
                e.seq,
                e.createdAt,
                e.actorEmail,
                e.actorRole,
                e.action,
                e.resourceType,
                e.resourceId,
                e.summary,
                e.entryHash,
              ]),
            );
            res.statusCode = 200;
            res.setHeader("Content-Type", "text/csv; charset=utf-8");
            res.setHeader("Content-Disposition", 'attachment; filename="agentgate-audit.csv"');
            res.end(csv);
            return;
          }
          sendJson(res, 200, { entries });
          return;
        }

        // --- Members & RBAC Matrix ---
        if (method === "GET" && pathname === "/api/v1/members") {
          requirePermission(auth, "members:read");
          sendJson(res, 200, {
            members: deps.repo.listMembers(auth.tenantId),
            roles: ALL_ROLES,
            rbacMatrix: getRoleMatrix(),
          });
          return;
        }

        if (method === "POST" && pathname === "/api/v1/members") {
          requirePermission(auth, "members:write");
          const body = parseWithSchema(createMemberSchema, await readJsonBody(req));
          const member = deps.repo.createUser({
            tenantId: auth.tenantId,
            email: body.email,
            fullName: body.fullName,
            passwordHash: hashPassword(body.password),
            role: body.role,
          });
          deps.repo.appendAudit({
            tenantId: auth.tenantId,
            actorEmail: auth.actorEmail,
            actorRole: auth.role,
            action: "member.created",
            resourceType: "user",
            resourceId: member.id,
            summary: `Added member ${member.email} with role ${member.role}`,
          });
          sendJson(res, 201, { member });
          return;
        }

        const memberMatch = /^\/api\/v1\/members\/([^/]+)$/.exec(pathname);
        if (method === "PATCH" && memberMatch?.[1]) {
          requirePermission(auth, "members:write");
          const id = decodeURIComponent(memberMatch[1]);
          const body = parseWithSchema(updateMemberSchema, await readJsonBody(req));
          const current = deps.repo.getUserById(auth.tenantId, id);
          if (!current) throw new HttpError(404, "NOT_FOUND", "Member not found.");
          const isDemotingOrDisablingOwner =
            current.role === "owner" &&
            current.status === "active" &&
            ((body.role !== undefined && body.role !== "owner") || body.status === "disabled");
          if (isDemotingOrDisablingOwner) {
            const activeOwners = deps.repo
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
          const member = deps.repo.updateMember(auth.tenantId, id, body);
          if (!member) throw new HttpError(404, "NOT_FOUND", "Member not found.");
          deps.repo.appendAudit({
            tenantId: auth.tenantId,
            actorEmail: auth.actorEmail,
            actorRole: auth.role,
            action: "member.updated",
            resourceType: "user",
            resourceId: id,
            summary: `Updated member ${member.email} (role=${member.role}, status=${member.status})`,
          });
          sendJson(res, 200, { member });
          return;
        }

        // --- API Keys ---
        if (method === "GET" && pathname === "/api/v1/api-keys") {
          requirePermission(auth, "api_keys:read");
          sendJson(res, 200, { apiKeys: deps.repo.listApiKeys(auth.tenantId) });
          return;
        }

        if (method === "POST" && pathname === "/api/v1/api-keys") {
          requirePermission(auth, "api_keys:write");
          const body = parseWithSchema(createApiKeySchema, await readJsonBody(req));
          const { rawKey, prefix, keyHash } = generateApiKey();
          const expiresAt = body.expiresInDays
            ? new Date(Date.now() + body.expiresInDays * 86400_000).toISOString()
            : null;
          const record = deps.repo.createApiKey({
            tenantId: auth.tenantId,
            name: body.name,
            prefix,
            keyHash,
            scopes: body.scopes,
            role: body.role,
            createdBy: auth.authType === "session" ? auth.actorId : null,
            expiresAt,
          });
          deps.repo.appendAudit({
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
          return;
        }

        const keyRevokeMatch = /^\/api\/v1\/api-keys\/([^/]+)\/revoke$/.exec(pathname);
        if (method === "POST" && keyRevokeMatch?.[1]) {
          requirePermission(auth, "api_keys:write");
          const id = decodeURIComponent(keyRevokeMatch[1]);
          const ok = deps.repo.revokeApiKey(auth.tenantId, id);
          if (!ok) throw new HttpError(404, "NOT_FOUND", "API key not found or already revoked.");
          deps.repo.appendAudit({
            tenantId: auth.tenantId,
            actorEmail: auth.actorEmail,
            actorRole: auth.role,
            action: "api_key.revoked",
            resourceType: "api_key",
            resourceId: id,
            summary: `Revoked API key ${id}`,
          });
          sendJson(res, 200, { revoked: true });
          return;
        }

        throw new HttpError(404, "NOT_FOUND", `Route not found: ${method} ${pathname}`);
      }

      // --- Static SPA Fallback ---
      if (method === "GET" && fs.existsSync(deps.staticDir)) {
        const resolvedRoot = path.resolve(deps.staticDir);
        const safeRel = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
        const candidate = path.resolve(resolvedRoot, safeRel);
        if (candidate !== resolvedRoot && !candidate.startsWith(`${resolvedRoot}${path.sep}`)) {
          throw new HttpError(403, "FORBIDDEN", "Invalid path.");
        }
        const filePath =
          fs.existsSync(candidate) && fs.statSync(candidate).isFile()
            ? candidate
            : path.join(resolvedRoot, "index.html");
        if (fs.existsSync(filePath)) {
          const ext = path.extname(filePath);
          res.statusCode = 200;
          res.setHeader("Content-Type", MIME_MAP[ext] ?? "application/octet-stream");
          fs.createReadStream(filePath).pipe(res);
          return;
        }
      }

      throw new HttpError(404, "NOT_FOUND", `Route not found: ${method} ${pathname}`);
    } catch (err) {
      sendError(res, err);
    }
  };
}
