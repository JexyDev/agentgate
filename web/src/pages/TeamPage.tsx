import { useEffect, useState, type FormEvent } from "react";
import { Ban, Check, Key, Minus, UserPlus } from "lucide-react";
import { apiFetch } from "../lib/api.js";
import { ErrorBanner, LoadingState, PageHeader, StatusBadge } from "../components/Ui.js";

interface MemberItem {
  id: string;
  email: string;
  fullName: string;
  role: string;
  status: "active" | "disabled";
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

const ROLE_SCOPES: Record<string, string[]> = {
  auditor: ["audit:read", "audit:verify", "audit:export", "traces:read", "dashboard:read"],
  developer: ["mcp:invoke", "traces:read", "simulator:run", "dashboard:read", "servers:read"],
  approver: ["approvals:read", "approvals:decide", "traces:read", "dashboard:read"],
  security_admin: [
    "dashboard:read",
    "traces:read",
    "policies:read",
    "policies:write",
    "vault:read",
    "audit:verify",
    "mcp:invoke",
  ],
};

export function TeamPage() {
  const [membersData, setMembersData] = useState<MembersResponse | null>(null);
  const [apiKeys, setApiKeys] = useState<ApiKeyItem[]>([]);
  const [newKeyName, setNewKeyName] = useState("");
  const [newKeyRole, setNewKeyRole] = useState("auditor");
  const [issuedRawKey, setIssuedRawKey] = useState<string | null>(null);

  const [memberEmail, setMemberEmail] = useState("");
  const [memberName, setMemberName] = useState("");
  const [memberPassword, setMemberPassword] = useState("");
  const [memberRole, setMemberRole] = useState("developer");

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

  async function addMember(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await apiFetch("/api/v1/members", {
        method: "POST",
        body: {
          email: memberEmail.trim(),
          fullName: memberName.trim(),
          password: memberPassword,
          role: memberRole,
        },
      });
      setMemberEmail("");
      setMemberName("");
      setMemberPassword("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to add member.");
    }
  }

  async function updateMember(
    id: string,
    patch: { role?: string; status?: "active" | "disabled" },
  ) {
    setError(null);
    try {
      await apiFetch(`/api/v1/members/${id}`, { method: "PATCH", body: patch });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update member.");
    }
  }

  async function issueKey(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setIssuedRawKey(null);
    try {
      const scopes = ROLE_SCOPES[newKeyRole] ?? ["traces:read"];
      const res = await apiFetch<{ rawKey: string }>("/api/v1/api-keys", {
        method: "POST",
        body: { name: newKeyName.trim(), role: newKeyRole, scopes },
      });
      setIssuedRawKey(res.rawKey);
      setNewKeyName("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to issue API key.");
    }
  }

  async function revokeKey(id: string) {
    setError(null);
    try {
      await apiFetch(`/api/v1/api-keys/${id}/revoke`, { method: "POST" });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to revoke API key.");
    }
  }

  if (loading) return <LoadingState label="Loading RBAC matrix..." />;
  if (error && !membersData) return <ErrorBanner message={error} onRetry={load} />;
  if (!membersData) return null;

  const permissions = Object.keys(membersData.rbacMatrix.owner ?? {});

  return (
    <div>
      <PageHeader
        title="Team, RBAC Matrix & API Keys"
        description="Manage workspace members, inspect the complete fail-closed 5-role permission matrix, and issue or revoke scoped API keys."
      />
      {error ? (
        <div className="mb-4">
          <ErrorBanner message={error} onRetry={load} />
        </div>
      ) : null}

      <div className="space-y-8">
        <section className="space-y-4">
          <div className="overflow-x-auto rounded-xl border border-zinc-800 bg-zinc-900/50">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-zinc-800 bg-zinc-900 text-zinc-400">
                <tr>
                  <th className="px-4 py-3 font-medium">Name</th>
                  <th className="px-4 py-3 font-medium">Email</th>
                  <th className="px-4 py-3 font-medium">Role</th>
                  <th className="px-4 py-3 font-medium">Status</th>
                  <th className="px-4 py-3 text-right font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {membersData.members.map((m) => (
                  <tr key={m.id}>
                    <td className="px-4 py-3 font-medium text-zinc-100">{m.fullName}</td>
                    <td className="px-4 py-3 font-mono text-zinc-400">{m.email}</td>
                    <td className="px-4 py-3">
                      <select
                        value={m.role}
                        aria-label={`Role for ${m.email}`}
                        onChange={(e) => void updateMember(m.id, { role: e.target.value })}
                        className="rounded border border-zinc-700 bg-zinc-950 px-2 py-1 font-mono text-[11px] text-emerald-300"
                      >
                        {membersData.roles.map((r) => (
                          <option key={r} value={r}>
                            {r}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge value={m.status} />
                    </td>
                    <td className="px-4 py-3 text-right">
                      <button
                        type="button"
                        onClick={() =>
                          void updateMember(m.id, {
                            status: m.status === "active" ? "disabled" : "active",
                          })
                        }
                        className="rounded border border-zinc-700 px-2 py-1 text-[11px] text-zinc-300 hover:bg-zinc-800"
                      >
                        {m.status === "active" ? "Disable" : "Enable"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <form
            onSubmit={addMember}
            className="grid gap-3 rounded-xl border border-zinc-800 bg-zinc-900/40 p-4 sm:grid-cols-5"
          >
            <input
              type="text"
              required
              placeholder="Full name"
              value={memberName}
              onChange={(e) => setMemberName(e.target.value)}
              className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-xs text-zinc-100"
            />
            <input
              type="email"
              required
              placeholder="member@company.com"
              value={memberEmail}
              onChange={(e) => setMemberEmail(e.target.value)}
              className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-xs text-zinc-100"
            />
            <input
              type="password"
              required
              minLength={8}
              placeholder="Password (min 8 chars)"
              value={memberPassword}
              onChange={(e) => setMemberPassword(e.target.value)}
              className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-xs text-zinc-100"
            />
            <select
              value={memberRole}
              onChange={(e) => setMemberRole(e.target.value)}
              className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
            >
              {membersData.roles.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
            <button
              type="submit"
              className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
            >
              <UserPlus className="h-3.5 w-3.5" /> Add Member
            </button>
          </form>
        </section>

        <section>
          <h2 className="mb-3 text-sm font-semibold text-zinc-100">
            Complete Permission Matrix ({permissions.length} Scopes)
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
                    <td className="px-4 py-2 font-mono text-zinc-300">{perm}</td>
                    {membersData.roles.map((role) => (
                      <td key={role} className="px-3 py-2 text-center">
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
              className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
            >
              <option value="auditor">auditor</option>
              <option value="developer">developer</option>
              <option value="approver">approver</option>
              <option value="security_admin">security_admin</option>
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
                  {!k.revokedAt ? (
                    <button
                      type="button"
                      onClick={() => void revokeKey(k.id)}
                      className="inline-flex items-center gap-1 rounded border border-rose-500/30 px-2 py-0.5 text-[11px] text-rose-300 hover:bg-rose-500/15"
                    >
                      <Ban className="h-3 w-3" /> Revoke
                    </button>
                  ) : null}
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
