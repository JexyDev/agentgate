import { encryptSecret, generateApiKey, maskSecret, sha256Hex } from "../../core/crypto.js";
import { toSafeCsv } from "../../core/csv.js";
import { canReplayDelivery, dispatchSignedWebhook } from "../../core/webhooks.js";
import { createWebhookSchema, simulateInvocationSchema } from "../../shared/schemas.js";
import { requirePermission } from "../auth-middleware.js";
import {
  HttpError,
  parsePositiveIntParam,
  parseWithSchema,
  readJsonBody,
  sendJson,
} from "../http-utils.js";
import type { RouteContext } from "./context.js";

export async function handleObservabilityRoutes(ctx: RouteContext): Promise<boolean> {
  const { req, res, url, pathname, method, auth, repo, gateway, vaultKey } = ctx;

  if (method === "GET" && pathname === "/api/v1/dashboard/overview") {
    requirePermission(auth, "dashboard:read");
    sendJson(res, 200, repo.getOverview(auth.tenantId));
    return true;
  }

  // --- Traces ---
  if (method === "GET" && pathname === "/api/v1/traces") {
    requirePermission(auth, "traces:read");
    const minRiskParam = url.searchParams.get("minRisk");
    const parsedMinRisk =
      minRiskParam !== null && minRiskParam.trim() !== "" ? Number(minRiskParam) : undefined;
    const traces = repo.listTraces(auth.tenantId, {
      decision: url.searchParams.get("decision") ?? undefined,
      agentName: url.searchParams.get("agent") ?? undefined,
      search: url.searchParams.get("search") ?? undefined,
      minRisk:
        parsedMinRisk !== undefined && Number.isFinite(parsedMinRisk) ? parsedMinRisk : undefined,
      limit: parsePositiveIntParam(url.searchParams.get("limit"), 100, 200),
    });
    sendJson(res, 200, { traces });
    return true;
  }

  const traceMatch = /^\/api\/v1\/traces\/([^/]+)$/.exec(pathname);
  if (method === "GET" && traceMatch?.[1]) {
    requirePermission(auth, "traces:read");
    const trace = repo.getTraceById(auth.tenantId, decodeURIComponent(traceMatch[1]));
    if (!trace) throw new HttpError(404, "NOT_FOUND", "Trace not found.");
    sendJson(res, 200, { trace });
    return true;
  }

  // --- Simulator ---
  if (method === "POST" && pathname === "/api/v1/simulator/evaluate") {
    requirePermission(auth, "simulator:run");
    const body = parseWithSchema(simulateInvocationSchema, await readJsonBody(req));
    const outcome = gateway.invoke({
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
      await ctx.emitWebhookEvent(auth.tenantId, "policy.denied", {
        traceId: outcome.trace.traceId,
        agent: body.agentName,
        server: body.serverName,
        tool: body.toolName,
        riskScore: outcome.trace.riskScore,
      });
    }
    if (!body.dryRun && outcome.approval) {
      await ctx.emitWebhookEvent(auth.tenantId, "approval.created", {
        approvalId: outcome.approval.id,
        agent: body.agentName,
        server: body.serverName,
        tool: body.toolName,
        riskScore: outcome.trace.riskScore,
      });
    }
    sendJson(res, 200, outcome);
    return true;
  }

  // --- Webhooks & DLQ ---
  if (method === "GET" && pathname === "/api/v1/webhooks") {
    requirePermission(auth, "webhooks:read");
    sendJson(res, 200, {
      endpoints: repo.listWebhookEndpoints(auth.tenantId),
      deliveries: repo.listWebhookDeliveries(auth.tenantId, 50),
    });
    return true;
  }

  if (method === "GET" && pathname === "/api/v1/webhooks/deliveries") {
    requirePermission(auth, "webhooks:read");
    sendJson(res, 200, {
      deliveries: repo.listWebhookDeliveries(
        auth.tenantId,
        parsePositiveIntParam(url.searchParams.get("limit"), 100, 200),
      ),
    });
    return true;
  }

  if (method === "POST" && pathname === "/api/v1/webhooks") {
    requirePermission(auth, "webhooks:write");
    const body = parseWithSchema(createWebhookSchema, await readJsonBody(req));
    const rawSecret = body.signingSecret ?? `whsec_${generateApiKey().rawKey.slice(8)}`;
    const enc = encryptSecret(rawSecret, vaultKey);
    const endpoint = repo.createWebhookEndpoint({
      tenantId: auth.tenantId,
      name: body.name,
      url: body.url,
      events: body.events,
      secretHash: sha256Hex(rawSecret),
      signingKeyCiphertext: enc.ciphertext,
      signingKeyIv: enc.iv,
      signingKeyTag: enc.authTag,
    });
    repo.appendAudit({
      tenantId: auth.tenantId,
      actorEmail: auth.actorEmail,
      actorRole: auth.role,
      action: "webhook.created",
      resourceType: "webhook_endpoint",
      resourceId: endpoint.id,
      summary: `Created webhook "${endpoint.name}" for ${endpoint.events.join(", ")}`,
    });
    sendJson(res, 201, { endpoint, signingSecretPreview: maskSecret(rawSecret) });
    return true;
  }

  const webhookDeleteMatch = /^\/api\/v1\/webhooks\/([^/]+)$/.exec(pathname);
  if (method === "DELETE" && webhookDeleteMatch?.[1]) {
    requirePermission(auth, "webhooks:write");
    const whId = decodeURIComponent(webhookDeleteMatch[1]);
    const deleted = repo.deleteWebhookEndpoint(auth.tenantId, whId);
    if (!deleted) throw new HttpError(404, "NOT_FOUND", "Webhook endpoint not found.");
    repo.appendAudit({
      tenantId: auth.tenantId,
      actorEmail: auth.actorEmail,
      actorRole: auth.role,
      action: "webhook.deleted",
      resourceType: "webhook_endpoint",
      resourceId: whId,
      summary: `Deleted webhook endpoint ${whId}`,
    });
    sendJson(res, 200, { deleted: true });
    return true;
  }

  const replayMatch = /^\/api\/v1\/webhooks\/deliveries\/([^/]+)\/replay$/.exec(pathname);
  if (method === "POST" && replayMatch?.[1]) {
    requirePermission(auth, "webhooks:write");
    const delivId = decodeURIComponent(replayMatch[1]);
    const deliv = repo.getWebhookDeliveryById(auth.tenantId, delivId);
    if (!deliv) throw new HttpError(404, "NOT_FOUND", "Webhook delivery not found.");
    if (!canReplayDelivery(deliv)) {
      throw new HttpError(409, "CANNOT_REPLAY", "Only retrying or DLQ deliveries can be replayed.");
    }
    const endpoint = repo.getWebhookEndpointById(auth.tenantId, deliv.endpointId);
    if (!endpoint) throw new HttpError(404, "NOT_FOUND", "Webhook endpoint not found.");
    const outcome = await dispatchSignedWebhook(
      endpoint,
      deliv.eventType,
      deliv.payload,
      vaultKey,
      {
        previousAttempts: deliv.attempts,
        allowPrivate: ctx.webhookAllowPrivate,
        fetchImpl: ctx.webhookFetchImpl,
        timeoutMs: 2500,
      },
    );
    const updated = repo.updateWebhookDelivery(auth.tenantId, delivId, outcome);
    repo.appendAudit({
      tenantId: auth.tenantId,
      actorEmail: auth.actorEmail,
      actorRole: auth.role,
      action: "webhook.replayed",
      resourceType: "webhook_delivery",
      resourceId: delivId,
      summary: `Replayed webhook delivery (${outcome.status})`,
    });
    sendJson(res, 200, { delivery: updated });
    return true;
  }

  // --- Audit Logs ---
  if (method === "GET" && pathname === "/api/v1/audit") {
    requirePermission(auth, "audit:read");
    sendJson(res, 200, {
      entries: repo.listAuditLogs(
        auth.tenantId,
        parsePositiveIntParam(url.searchParams.get("limit"), 100, 500),
      ),
      verification: repo.verifyTenantAuditChain(auth.tenantId),
    });
    return true;
  }

  if (method === "GET" && pathname === "/api/v1/audit/verify") {
    requirePermission(auth, "audit:verify");
    sendJson(res, 200, repo.verifyTenantAuditChain(auth.tenantId));
    return true;
  }

  if (method === "GET" && pathname === "/api/v1/audit/export") {
    requirePermission(auth, "audit:export");
    const format = url.searchParams.get("format") ?? "json";
    const entries = repo.listAuditLogs(auth.tenantId, 500);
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
      return true;
    }
    sendJson(res, 200, { entries });
    return true;
  }

  return false;
}
