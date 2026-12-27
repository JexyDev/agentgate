import { decryptSecret, signWebhookPayload } from "./crypto.js";
import type { WebhookDeliveryRecord, WebhookEndpointRecord } from "../shared/types.js";

export interface DispatchOutcome {
  status: "delivered" | "retrying" | "dlq";
  attempts: number;
  lastStatusCode: number | null;
  lastError: string | null;
  nextRetryAt: string | null;
  deliveredAt: string | null;
  signature: string;
}

const MAX_ATTEMPTS = 3;

function isPrivateOrLoopbackHost(rawHost: string): boolean {
  // Normalize IPv6 brackets and trailing DNS root dot.
  const host = rawHost
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.$/, "");

  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host === "::1" ||
    host === "::" ||
    host === "0.0.0.0" ||
    host === "169.254.169.254"
  ) {
    return true;
  }

  // IPv6 private/link-local/mapped ranges (::ffff:..., fc00::/7, fe80::/10)
  if (host.includes(":")) {
    if (
      host.startsWith("fc") ||
      host.startsWith("fd") ||
      host.startsWith("fe8") ||
      host.startsWith("fe9") ||
      host.startsWith("fea") ||
      host.startsWith("feb") ||
      host.startsWith("::ffff:")
    ) {
      return true;
    }
    return false;
  }

  // IPv4 private, loopback, link-local, CGNAT (100.64.0.0/10), and unspecified ranges.
  return (
    host.startsWith("0.") ||
    host.startsWith("10.") ||
    host.startsWith("127.") ||
    host.startsWith("169.254.") ||
    host.startsWith("192.168.") ||
    /^100\.(6[4-9]|[7-9]\d|1[0-1]\d|12[0-7])\./.test(host) ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(host)
  );
}

export function isAllowedWebhookUrl(rawUrl: string, allowPrivate = false): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return false;
    }
    if (allowPrivate) {
      return true;
    }
    return !isPrivateOrLoopbackHost(parsed.hostname);
  } catch {
    return false;
  }
}

export async function dispatchSignedWebhook(
  endpoint: WebhookEndpointRecord,
  eventType: string,
  payload: Record<string, unknown>,
  vaultKey: Buffer,
  options: {
    timeoutMs?: number;
    previousAttempts?: number;
    fetchImpl?: typeof fetch;
    allowPrivate?: boolean;
  } = {},
): Promise<DispatchOutcome> {
  const timestamp = Math.floor(Date.now() / 1000).toString();
  const body = JSON.stringify({ event: eventType, timestamp, data: payload });
  const signingSecret = decryptSecret(
    {
      ciphertext: endpoint.signingKeyCiphertext,
      iv: endpoint.signingKeyIv,
      authTag: endpoint.signingKeyTag,
    },
    vaultKey,
  );
  const signature = signWebhookPayload(timestamp, body, signingSecret);
  const attempts = (options.previousAttempts ?? 0) + 1;

  if (!isAllowedWebhookUrl(endpoint.url, options.allowPrivate ?? false)) {
    return {
      status: attempts >= MAX_ATTEMPTS ? "dlq" : "retrying",
      attempts,
      lastStatusCode: null,
      lastError: "Blocked webhook destination (SSRF protection policy)",
      nextRetryAt:
        attempts >= MAX_ATTEMPTS ? null : new Date(Date.now() + 60_000 * attempts).toISOString(),
      deliveredAt: null,
      signature,
    };
  }

  const fetchFn = options.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs ?? 4000);

  try {
    const res = await fetchFn(endpoint.url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-AgentGate-Event": eventType,
        "X-AgentGate-Signature": signature,
        "X-AgentGate-Timestamp": timestamp,
      },
      body,
      signal: controller.signal,
    });
    clearTimeout(timer);

    if (res.ok) {
      return {
        status: "delivered",
        attempts,
        lastStatusCode: res.status,
        lastError: null,
        nextRetryAt: null,
        deliveredAt: new Date().toISOString(),
        signature,
      };
    }

    const terminal = attempts >= MAX_ATTEMPTS;
    const backoffSeconds = Math.min(300, 15 * 2 ** (attempts - 1));
    return {
      status: terminal ? "dlq" : "retrying",
      attempts,
      lastStatusCode: res.status,
      lastError: `HTTP ${res.status} ${res.statusText}`,
      nextRetryAt: terminal ? null : new Date(Date.now() + backoffSeconds * 1000).toISOString(),
      deliveredAt: null,
      signature,
    };
  } catch (err: unknown) {
    clearTimeout(timer);
    const terminal = attempts >= MAX_ATTEMPTS;
    const backoffSeconds = Math.min(300, 15 * 2 ** (attempts - 1));
    const msg = err instanceof Error ? err.message : "Network error";
    return {
      status: terminal ? "dlq" : "retrying",
      attempts,
      lastStatusCode: null,
      lastError: msg,
      nextRetryAt: terminal ? null : new Date(Date.now() + backoffSeconds * 1000).toISOString(),
      deliveredAt: null,
      signature,
    };
  }
}

export function canReplayDelivery(delivery: WebhookDeliveryRecord): boolean {
  return delivery.status === "dlq" || delivery.status === "retrying";
}
