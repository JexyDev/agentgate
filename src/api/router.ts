import fs from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import path from "node:path";
import { deriveVaultKey, signSessionToken, verifyPassword } from "../core/crypto.js";
import { dispatchSignedWebhook } from "../core/webhooks.js";
import type { AgentGateRepository } from "../db/repository.js";
import { DEMO_PASSWORD, DEMO_USERS } from "../db/seed.js";
import type { McpGateway } from "../mcp/gateway.js";
import { jsonRpcRequestSchema, loginSchema } from "../shared/schemas.js";
import { APP_VERSION } from "../shared/version.js";
import { authenticateRequest, requirePermission } from "./auth-middleware.js";
import {
  HttpError,
  applySecurityHeaders,
  parseWithSchema,
  readJsonBody,
  sendError,
  sendJson,
} from "./http-utils.js";
import { renderPrometheusMetrics } from "./metrics.js";
import { buildOpenApiSpec } from "./openapi.js";
import type { RouteContext } from "./routes/context.js";
import { handleGovernanceRoutes } from "./routes/governance-routes.js";
import { handleObservabilityRoutes } from "./routes/observability-routes.js";
import { handleRegistryRoutes } from "./routes/registry-routes.js";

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
    applySecurityHeaders(res, req.headers.origin, deps.allowedOrigins);
    if (req.method === "OPTIONS") {
      res.statusCode = 204;
      res.end();
      return;
    }

    const url = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);
    const pathname = url.pathname;
    const method = req.method ?? "GET";

    try {
      // --- Public probes & metadata ---
      if (method === "GET" && pathname === "/health") {
        sendJson(res, 200, { status: "ok", service: "agentgate", version: APP_VERSION });
        return;
      }
      if (method === "GET" && pathname === "/ready") {
        sendJson(res, 200, { status: "ready", tenants: deps.repo.listTenants().length });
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
          tenant: deps.repo.getTenantById(user.tenantId),
        });
        return;
      }

      // --- MCP JSON-RPC 2.0 Gateway ---
      if (method === "POST" && pathname === "/mcp") {
        const auth = authenticateRequest(req, deps.repo, deps.sessionSecret);
        requirePermission(auth, "mcp:invoke");
        const rpc = parseWithSchema(jsonRpcRequestSchema, await readJsonBody(req));
        sendJson(
          res,
          200,
          deps.gateway.handleJsonRpc(auth.tenantId, auth.actorEmail, auth.role, rpc),
        );
        return;
      }

      // --- Protected API v1 ---
      if (pathname.startsWith("/api/v1/")) {
        const auth = authenticateRequest(req, deps.repo, deps.sessionSecret);
        if (method === "GET" && pathname === "/api/v1/auth/me") {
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
            tenant: deps.repo.getTenantById(auth.tenantId),
          });
          return;
        }

        const routeCtx: RouteContext = {
          req,
          res,
          url,
          pathname,
          method,
          auth,
          repo: deps.repo,
          gateway: deps.gateway,
          vaultKey,
          webhookAllowPrivate: deps.webhookAllowPrivate ?? false,
          webhookFetchImpl: deps.webhookFetchImpl,
          emitWebhookEvent,
        };

        if (await handleObservabilityRoutes(routeCtx)) return;
        if (await handleGovernanceRoutes(routeCtx)) return;
        if (await handleRegistryRoutes(routeCtx)) return;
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
