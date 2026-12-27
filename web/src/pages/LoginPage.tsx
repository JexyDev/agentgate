import { useEffect, useState, type FormEvent } from "react";
import { Shield, Lock, ArrowRight } from "lucide-react";
import { apiFetch, setStoredToken, type AuthUser, type TenantInfo } from "../lib/api.js";
import { ErrorBanner } from "../components/Ui.js";

interface DemoInfoResponse {
  demoEnabled: boolean;
  accounts: Array<{ email: string; fullName: string; role: string }>;
  passwordHint: string | null;
}

export function LoginPage({
  onAuthenticated,
}: {
  onAuthenticated: (user: AuthUser, tenant: TenantInfo) => void;
}) {
  const [email, setEmail] = useState("owner@acme.local");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [demoInfo, setDemoInfo] = useState<DemoInfoResponse | null>(null);

  useEffect(() => {
    void apiFetch<DemoInfoResponse>("/api/v1/auth/demo-info", { token: null })
      .then((info) => {
        setDemoInfo(info);
        if (info.demoEnabled && info.passwordHint) {
          setPassword(info.passwordHint);
        }
      })
      .catch(() => {
        setDemoInfo(null);
      });
  }, []);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ token: string; user: AuthUser; tenant: TenantInfo }>(
        "/api/v1/auth/login",
        {
          method: "POST",
          body: { email, password },
          token: null,
        },
      );
      setStoredToken(res.token);
      onAuthenticated(res.user, res.tenant);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sign-in failed.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-zinc-950 px-4 py-10">
      <div className="grid w-full max-w-4xl overflow-hidden rounded-2xl border border-zinc-800 bg-zinc-900/60 shadow-2xl md:grid-cols-2">
        <div className="flex flex-col justify-between border-b border-zinc-800 bg-zinc-950 p-8 md:border-r md:border-b-0">
          <div>
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-emerald-500/40 bg-emerald-500/15 text-emerald-400">
                <Shield className="h-5 w-5" />
              </div>
              <div>
                <h1 className="text-lg font-semibold text-zinc-50">AgentGate</h1>
                <p className="font-mono text-xs text-zinc-500">v1.0.0 • MCP Control Plane</p>
              </div>
            </div>
            <p className="mt-6 text-sm leading-relaxed text-zinc-300">
              Multi-tenant security gateway for Model Context Protocol (MCP) tools. Enforce RBAC,
              token-bucket limits, DLP redaction, human-in-the-loop approvals, encrypted secret
              injection, and tamper-evident audit chains.
            </p>
          </div>

          <div className="mt-8 space-y-2 border-t border-zinc-800 pt-5 text-xs text-zinc-500">
            <div className="flex items-center gap-2">
              <Lock className="h-3.5 w-3.5 text-emerald-400" />
              AES-256-GCM Secret Vault &amp; SHA-256 Audit Chain
            </div>
            <div className="font-mono">POST /mcp • GET /metrics • /api/v1/openapi.json</div>
          </div>
        </div>

        <div className="p-8">
          <h2 className="text-base font-semibold text-zinc-100">Sign in to workspace</h2>
          <p className="mt-1 text-xs text-zinc-400">
            Authenticate with your tenant account to inspect traces and manage policies.
          </p>

          <form onSubmit={handleSubmit} className="mt-6 space-y-4">
            {error ? <ErrorBanner message={error} /> : null}
            <div>
              <label htmlFor="email" className="mb-1.5 block text-xs font-medium text-zinc-300">
                Email
              </label>
              <input
                id="email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 outline-none focus:border-emerald-500"
              />
            </div>
            <div>
              <label htmlFor="password" className="mb-1.5 block text-xs font-medium text-zinc-300">
                Password
              </label>
              <input
                id="password"
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 outline-none focus:border-emerald-500"
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="flex w-full items-center justify-center gap-2 rounded-lg bg-emerald-600 px-4 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-emerald-500 disabled:opacity-60"
            >
              <span>{loading ? "Signing in..." : "Sign in"}</span>
              <ArrowRight className="h-4 w-4" />
            </button>
          </form>

          {demoInfo?.demoEnabled && demoInfo.accounts.length > 0 ? (
            <div className="mt-6 rounded-xl border border-amber-500/30 bg-amber-500/5 p-3.5">
              <div className="mb-2 text-[11px] font-medium text-amber-300">
                Local Sandbox Accounts (disabled when AGENTGATE_SEED_DEMO=false)
              </div>
              <div className="flex flex-wrap gap-1.5">
                {demoInfo.accounts.map((acc) => (
                  <button
                    key={acc.email}
                    type="button"
                    onClick={() => {
                      setEmail(acc.email);
                      if (demoInfo.passwordHint) setPassword(demoInfo.passwordHint);
                    }}
                    className="rounded-md border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono text-[10px] text-zinc-300 hover:border-emerald-500/50 hover:text-emerald-300"
                  >
                    {acc.role}
                  </button>
                ))}
              </div>
            </div>
          ) : null}
        </div>
      </div>
    </div>
  );
}
