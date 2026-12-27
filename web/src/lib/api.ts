const TOKEN_KEY = "agentgate_session_token";

export interface AuthUser {
  id: string;
  email: string;
  fullName: string;
  role: "owner" | "security_admin" | "developer" | "approver" | "auditor";
  tenantId: string;
}

export interface TenantInfo {
  id: string;
  slug: string;
  name: string;
  plan: string;
  rateLimitRpm: number;
}

export function getStoredToken(): string | null {
  try {
    return localStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setStoredToken(token: string | null): void {
  try {
    if (token) {
      localStorage.setItem(TOKEN_KEY, token);
    } else {
      localStorage.removeItem(TOKEN_KEY);
    }
  } catch {
    // ignore storage errors in restricted contexts
  }
}

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

export async function apiFetch<T>(
  path: string,
  options: { method?: string; body?: unknown; token?: string | null } = {},
): Promise<T> {
  const headers: Record<string, string> = {};
  const token = options.token !== undefined ? options.token : getStoredToken();
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  const res = await fetch(path, {
    method: options.method ?? "GET",
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const text = await res.text();
  const data = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  if (!res.ok) {
    const errObj = data.error as { code?: string; message?: string } | undefined;
    throw new ApiError(
      res.status,
      errObj?.code ?? "REQUEST_FAILED",
      errObj?.message ?? `Request failed (${res.status})`,
    );
  }
  return data as T;
}

export async function downloadAuditExport(format: "csv" | "json"): Promise<void> {
  const token = getStoredToken();
  const res = await fetch(`/api/v1/audit/export?format=${format}`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (!res.ok) {
    throw new ApiError(
      res.status,
      "EXPORT_FAILED",
      `${format.toUpperCase()} export failed (${res.status})`,
    );
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `agentgate-audit.${format}`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function downloadAuditCsv(): Promise<void> {
  return downloadAuditExport("csv");
}
