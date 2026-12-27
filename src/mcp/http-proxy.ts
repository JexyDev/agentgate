import { decryptSecret } from "../core/crypto.js";
import { isAllowedWebhookUrl } from "../core/webhooks.js";
import type { VaultSecretRecord } from "../shared/types.js";

export interface HttpUpstreamOptions {
  endpoint: string;
  toolName: string;
  args: Record<string, unknown>;
  vaultSecret?: VaultSecretRecord | null;
  vaultKey?: Buffer | null;
  timeoutMs?: number;
  maxRetries?: number;
  allowPrivate?: boolean;
  fetchImpl?: typeof fetch;
}

export interface HttpUpstreamResult {
  ok: boolean;
  statusCode: number | null;
  injectedSecretName: string | null;
  attempts: number;
  result: Record<string, unknown>;
}

/**
 * Forwards an MCP `tools/call` JSON-RPC 2.0 request to a remote HTTP MCP server.
 * Vault credentials are decrypted strictly in memory immediately before dispatch
 * and are never returned in results, error strings, or trace metadata.
 */
export async function forwardToHttpMcpServer(
  options: HttpUpstreamOptions,
): Promise<HttpUpstreamResult> {
  const allowPrivate = options.allowPrivate ?? false;
  if (!isAllowedWebhookUrl(options.endpoint, allowPrivate)) {
    throw new Error("Blocked upstream MCP endpoint (SSRF protection policy).");
  }

  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json",
  };

  let injectedSecretName: string | null = null;
  if (options.vaultSecret && options.vaultSecret.status === "active" && options.vaultKey) {
    const plaintext = decryptSecret(
      {
        ciphertext: options.vaultSecret.ciphertext,
        iv: options.vaultSecret.iv,
        authTag: options.vaultSecret.authTag,
      },
      options.vaultKey,
    );
    headers.Authorization = `Bearer ${plaintext}`;
    injectedSecretName = options.vaultSecret.name;
  }

  const rpcPayload = JSON.stringify({
    jsonrpc: "2.0",
    id: `ag_${Date.now()}`,
    method: "tools/call",
    params: {
      name: options.toolName,
      arguments: options.args,
    },
  });

  const fetchFn = options.fetchImpl ?? fetch;
  const maxRetries = Math.max(1, Math.min(3, options.maxRetries ?? 2));
  const timeoutMs = Math.max(200, Math.min(15_000, options.timeoutMs ?? 4000));

  let lastError = "Unknown upstream failure";
  let lastStatus: number | null = null;
  let attemptsMade = 0;

  for (let attempt = 1; attempt <= maxRetries; attempt += 1) {
    attemptsMade = attempt;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetchFn(options.endpoint, {
        method: "POST",
        headers,
        body: rpcPayload,
        signal: controller.signal,
      });
      clearTimeout(timer);
      lastStatus = res.status;

      if (res.ok) {
        const rawText = await res.text();
        let parsed: unknown;
        if (!rawText.trim()) {
          parsed = {};
        } else {
          try {
            parsed = JSON.parse(rawText) as unknown;
          } catch {
            parsed = { rawBody: rawText.slice(0, 4096) };
          }
        }
        return {
          ok: true,
          statusCode: res.status,
          injectedSecretName,
          attempts: attemptsMade,
          result: {
            mode: "http_proxy",
            statusCode: res.status,
            injectedSecret: injectedSecretName,
            upstreamResponse: parsed,
          },
        };
      }

      lastError = `Upstream HTTP ${res.status} ${res.statusText}`;
      // Do not retry client 4xx errors other than 429 rate limiting.
      if (res.status >= 400 && res.status < 500 && res.status !== 429) {
        break;
      }
    } catch (err: unknown) {
      clearTimeout(timer);
      lastError = err instanceof Error ? err.message : "Network error";
    }

    if (attempt < maxRetries) {
      const delayMs = 80 * 2 ** (attempt - 1);
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }
  }

  return {
    ok: false,
    statusCode: lastStatus,
    injectedSecretName,
    attempts: attemptsMade,
    result: {
      mode: "http_proxy",
      error: lastError,
      statusCode: lastStatus,
      injectedSecret: injectedSecretName,
    },
  };
}
