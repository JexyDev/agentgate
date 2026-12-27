import { useEffect, useState, type FormEvent } from "react";
import { Check, Key, Minus } from "lucide-react";
import { apiFetch } from "../lib/api.js";
import { ErrorBanner, LoadingState, PageHeader, StatusBadge } from "../components/Ui.js";

interface MemberItem {
  id: string;
  email: string;
  fullName: string;
  role: string;
  status: string;
}

interface ApiKeyItem {
  id: string;
  name: string;
  prefix: string;
  role: string;
  scopes: string[];
  revokedAt: string | null;
}

interface MembersResponse {
  members: MemberItem[];
  roles: string[];
  rbacMatrix: Record<string, Record<string, boolean>>;
}

export function TeamPage() {
  const [membersData, setMembersData] = useState<MembersResponse | null>(null);
  const [apiKeys, setApiKeys] = useState<ApiKeyItem[]>([]);
  const [newKeyName, setNewKeyName] = useState("");
  const [newKeyRole, setNewKeyRole] = useState("auditor");
  const [issuedRawKey, setIssuedRawKey] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const mRes = await apiFetch<MembersResponse>("/api/v1/members");
      setMembersData(mRes);
      try {
        const kRes = await apiFetch<{ apiKeys: ApiKeyItem[] }>("/api/v1/api-keys");
        setApiKeys(kRes.apiKeys);
      } catch {
        setApiKeys([]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load team & RBAC matrix.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function issueKey(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setIssuedRawKey(null);
    try {
      const scopes =
        newKeyRole === "auditor"
          ? ["audit:read", "audit:verify", "traces:read"]
          : ["mcp:invoke", "traces:read", "dashboard:read"];
      const res = await apiFetch<{ rawKey: string }>("/api/v1/api-keys", {
        method: "POST",
        body: { name: newKeyName, role: newKeyRole, scopes },
      });
      setIssuedRawKey(res.rawKey);
      setNewKeyName("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to issue API key.");
    }
  }

  if (loading) return <LoadingState label="Loading RBAC matrix..." />;
  if (error && !membersData) return <ErrorBanner message={error} onRetry={load} />;
  if (!membersData) return null;

  const permissions = Object.keys(membersData.rbacMatrix.owner ?? {}).slice(0, 12);

  return (
    <div>
      <PageHeader
        title="Team, RBAC Matrix & API Keys"
        description="Fail-closed 5-role access control and SHA-256 hashed scoped API keys (shown once at issuance)."
      />
      {error ? (
        <div className="mb-4">
          <ErrorBanner message={error} onRetry={load} />
        </div>
      ) : null}

      <div className="space-y-8">
        <section className="overflow-x-auto rounded-xl border border-zinc-800 bg-zinc-900/50">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-zinc-800 bg-zinc-900 text-zinc-400">
              <tr>
                <th className="px-4 py-3 font-medium">Name</th>
                <th className="px-4 py-3 font-medium">Email</th>
                <th className="px-4 py-3 font-medium">Role</th>
                <th className="px-4 py-3 font-medium">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/70">
              {membersData.members.map((m) => (
                <tr key={m.id}>
                  <td className="px-4 py-3 font-medium text-zinc-100">{m.fullName}</td>
                  <td className="px-4 py-3 font-mono text-zinc-400">{m.email}</td>
                  <td className="px-4 py-3 font-mono text-emerald-300">{m.role}</td>
                  <td className="px-4 py-3">
                    <StatusBadge value={m.status} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>

        <section>
          <h2 className="mb-3 text-sm font-semibold text-zinc-100">
            Permission Matrix (Sample Core Scopes)
          </h2>
          <div className="overflow-x-auto rounded-xl border border-zinc-800 bg-zinc-900/50">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-zinc-800 bg-zinc-900 text-zinc-400">
                <tr>
                  <th className="px-4 py-3 font-medium">Permission</th>
                  {membersData.roles.map((r) => (
                    <th key={r} className="px-3 py-3 text-center font-mono font-medium">
                      {r}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {permissions.map((perm) => (
                  <tr key={perm}>
                    <td className="px-4 py-2.5 font-mono text-zinc-300">{perm}</td>
                    {membersData.roles.map((role) => (
                      <td key={role} className="px-3 py-2.5 text-center">
                        {membersData.rbacMatrix[role]?.[perm] ? (
                          <Check className="mx-auto h-4 w-4 text-emerald-400" />
                        ) : (
                          <Minus className="mx-auto h-4 w-4 text-zinc-700" />
                        )}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-5">
          <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-zinc-100">
            <Key className="h-4 w-4 text-emerald-400" /> Scoped API Keys
          </h2>
          <form onSubmit={issueKey} className="mb-4 flex flex-wrap gap-2">
            <input
              type="text"
              required
              placeholder="Key label (e.g. ci-audit-bot)"
              value={newKeyName}
              onChange={(e) => setNewKeyName(e.target.value)}
              className="min-w-[200px] flex-1 rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-xs text-zinc-100"
            />
            <select
              value={newKeyRole}
              onChange={(e) => setNewKeyRole(e.target.value)}
              className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-xs text-zinc-100"
            >
              <option value="auditor">auditor</option>
              <option value="developer">developer</option>
            </select>
            <button
              type="submit"
              className="rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
            >
              Issue Key
            </button>
          </form>

          {issuedRawKey ? (
            <div className="mb-4 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200">
              <div className="font-semibold">Copy this key now — it will never be shown again:</div>
              <code className="mt-1 block break-all font-mono text-zinc-100">{issuedRawKey}</code>
            </div>
          ) : null}

          <div className="space-y-2">
            {apiKeys.map((k) => (
              <div
                key={k.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs"
              >
                <div>
                  <span className="font-medium text-zinc-200">{k.name}</span>
                  <span className="ml-2 font-mono text-zinc-500">{k.prefix}…</span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-[11px] text-emerald-300">{k.role}</span>
                  <StatusBadge value={k.revokedAt ? "revoked" : "active"} />
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
