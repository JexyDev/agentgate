import type { IncomingMessage, ServerResponse } from "node:http";
import type { AgentGateRepository } from "../../db/repository.js";
import type { McpGateway } from "../../mcp/gateway.js";
import type { AuthContext } from "../../shared/types.js";

export interface RouteContext {
  req: IncomingMessage;
  res: ServerResponse;
  url: URL;
  pathname: string;
  method: string;
  auth: AuthContext;
  repo: AgentGateRepository;
  gateway: McpGateway;
  vaultKey: Buffer;
  webhookAllowPrivate: boolean;
  webhookFetchImpl?: typeof fetch;
  emitWebhookEvent: (
    tenantId: string,
    eventType: string,
    payload: Record<string, unknown>,
  ) => Promise<void>;
}

export function getIdempotencyKey(req: IncomingMessage): string | null {
  const raw = req.headers["idempotency-key"];
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (trimmed.length < 4 || trimmed.length > 128) return null;
  return trimmed;
}
