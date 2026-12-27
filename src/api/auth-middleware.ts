import type { IncomingMessage } from "node:http";
import { sha256Hex, verifySessionToken } from "../core/crypto.js";
import type { AgentGateRepository } from "../db/repository.js";
import { hasPermission, type Permission } from "../shared/rbac.js";
import type { AuthContext } from "../shared/types.js";
import { HttpError } from "./http-utils.js";

export function authenticateRequest(
  req: IncomingMessage,
  repo: AgentGateRepository,
  sessionSecret: string,
): AuthContext {
  const authHeader = req.headers.authorization;
  const apiKeyHeader = req.headers["x-api-key"];
  const tenantHeader = req.headers["x-tenant-id"];

  let auth: AuthContext | null = null;

  const rawApiKey =
    typeof apiKeyHeader === "string"
      ? apiKeyHeader.trim()
      : authHeader?.startsWith("Bearer ag_live_")
        ? authHeader.slice(7).trim()
        : null;

  if (rawApiKey) {
    const keyHash = sha256Hex(rawApiKey);
    const key = repo.findApiKeyByHash(keyHash);
    if (!key || key.revokedAt) {
      throw new HttpError(401, "INVALID_API_KEY", "API key is invalid or revoked.");
    }
    if (key.expiresAt && Date.now() > Date.parse(key.expiresAt)) {
      throw new HttpError(401, "API_KEY_EXPIRED", "API key has expired.");
    }
    repo.touchApiKey(key.id);
    auth = {
      tenantId: key.tenantId,
      actorId: key.id,
      actorEmail: `apikey:${key.prefix}`,
      role: key.role,
      authType: "api_key",
      scopes: key.scopes,
    };
  } else if (authHeader?.startsWith("Bearer ")) {
    const token = authHeader.slice(7).trim();
    const payload = verifySessionToken(token, sessionSecret);
    if (!payload) {
      throw new HttpError(401, "INVALID_SESSION", "Session token is invalid or expired.");
    }
    const user = repo.getUserById(payload.tenantId, payload.sub);
    if (!user || user.status !== "active") {
      throw new HttpError(401, "USER_DISABLED", "User account is disabled or missing.");
    }
    auth = {
      tenantId: user.tenantId,
      actorId: user.id,
      actorEmail: user.email,
      role: user.role,
      authType: "session",
      scopes: ["*"],
    };
  }

  if (!auth) {
    throw new HttpError(401, "UNAUTHORIZED", "Authentication required.");
  }

  if (
    typeof tenantHeader === "string" &&
    tenantHeader.trim() &&
    tenantHeader.trim() !== auth.tenantId
  ) {
    throw new HttpError(
      403,
      "TENANT_MISMATCH",
      "X-Tenant-Id header does not match authenticated tenant context.",
    );
  }

  return auth;
}

export function requirePermission(auth: AuthContext, permission: Permission): void {
  if (!hasPermission(auth.role, permission)) {
    throw new HttpError(
      403,
      "FORBIDDEN",
      `Role "${auth.role}" lacks required permission "${permission}".`,
    );
  }
  if (
    auth.authType === "api_key" &&
    !auth.scopes.includes("*") &&
    !auth.scopes.includes(permission)
  ) {
    throw new HttpError(
      403,
      "INSUFFICIENT_SCOPE",
      `API key is missing required scope "${permission}".`,
    );
  }
}
