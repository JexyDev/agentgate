import { useEffect, useState, type FormEvent } from "react";
import {
  Bot,
  PauseCircle,
  PlayCircle,
  Plus,
  RotateCcw,
  Send,
  Server,
  ShieldOff,
} from "lucide-react";
import { apiFetch } from "../lib/api.js";
import { ErrorBanner, LoadingState, PageHeader, StatusBadge } from "../components/Ui.js";

interface ServerItem {
  id: string;
  name: string;
  transport: string;
  endpoint: string;
  description: string;
  status: "active" | "paused" | "degraded";
  tools: Array<{ name: string; riskLevel: string; baseRiskScore: number }>;
}

interface AgentItem {
  id: string;
  name: string;
  framework: string;
  ownerEmail: string;
  roleScope: string;
  status: "active" | "quarantined" | "retired";
  rateLimitRpm: number;
  totalCalls: number;
  blockedCalls: number;
}

interface VaultSecretOption {
  id: string;
  name: string;
  status: string;
}

export function RegistryPage() {
  const [servers, setServers] = useState<ServerItem[]>([]);
  const [agents, setAgents] = useState<AgentItem[]>([]);
  const [vaultSecrets, setVaultSecrets] = useState<VaultSecretOption[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Register agent form state
  const [agentName, setAgentName] = useState("");
  const [agentFramework, setAgentFramework] = useState("Claude Code / MCP");
  const [agentOwnerEmail, setAgentOwnerEmail] = useState("dev@acme.local");
  const [agentRpm, setAgentRpm] = useState(60);

  // Register server form state
  const [serverName, setServerName] = useState("");
  const [serverTransport, setServerTransport] = useState<"http" | "stdio" | "sandbox">("http");
  const [serverEndpoint, setServerEndpoint] = useState("https://mcp.example.com/rpc");
  const [serverDescription, setServerDescription] = useState("");
  const [serverToolName, setServerToolName] = useState("fetch_status");

  // HTTP proxy test state
  const [proxyServerId, setProxyServerId] = useState<string | null>(null);
  const [proxyTool, setProxyTool] = useState("fetch_status");
  const [proxySecretId, setProxySecretId] = useState("");
  const [proxyArgs, setProxyArgs] = useState("{}");
  const [proxyResult, setProxyResult] = useState<string | null>(null);
  const [proxyBusy, setProxyBusy] = useState(false);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const [sRes, aRes] = await Promise.all([
        apiFetch<{ servers: ServerItem[] }>("/api/v1/servers"),
        apiFetch<{ agents: AgentItem[] }>("/api/v1/agents"),
      ]);
      setServers(sRes.servers);
      setAgents(aRes.agents);
      try {
        const vRes = await apiFetch<{ secrets: VaultSecretOption[] }>("/api/v1/vault");
        setVaultSecrets(vRes.secrets.filter((s) => s.status === "active"));
      } catch {
        setVaultSecrets([]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load registry.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function toggleAgent(agent: AgentItem) {
    setError(null);
    const action = agent.status === "quarantined" ? "restore" : "quarantine";
    try {
      await apiFetch(`/api/v1/agents/${agent.id}/${action}`, { method: "POST" });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to ${action} agent.`);
    }
  }

  async function toggleServerStatus(server: ServerItem) {
    setError(null);
    const nextStatus = server.status === "paused" ? "active" : "paused";
    try {
      await apiFetch(`/api/v1/servers/${server.id}`, {
        method: "PATCH",
        body: { status: nextStatus },
      });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update server status.");
    }
  }

  async function registerAgent(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await apiFetch("/api/v1/agents", {
        method: "POST",
        body: {
          name: agentName.trim(),
          framework: agentFramework.trim(),
          ownerEmail: agentOwnerEmail.trim(),
          roleScope: "developer",
          rateLimitRpm: Number(agentRpm),
        },
      });
      setAgentName("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to register agent.");
    }
  }

  async function registerServer(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await apiFetch("/api/v1/servers", {
        method: "POST",
        body: {
          name: serverName.trim(),
          transport: serverTransport,
          endpoint: serverEndpoint.trim(),
          description: serverDescription.trim(),
          tools: serverToolName.trim()
            ? [
                {
                  name: serverToolName.trim(),
                  description: "Registered tool endpoint",
                  riskLevel: "low",
                  baseRiskScore: 20,
                  estimatedCostUsd: 0.002,
                },
              ]
            : [],
        },
      });
      setServerName("");
      setServerDescription("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to register MCP server.");
    }
  }

  async function runProxyTest(e: FormEvent) {
    e.preventDefault();
    if (!proxyServerId) return;
    setProxyBusy(true);
    setError(null);
    setProxyResult(null);
    try {
      const parsedArgs = JSON.parse(proxyArgs) as Record<string, unknown>;
      const res = await apiFetch<Record<string, unknown>>(
        `/api/v1/servers/${proxyServerId}/proxy-call`,
        {
          method: "POST",
          body: {
            toolName: proxyTool.trim(),
            arguments: parsedArgs,
            ...(proxySecretId ? { vaultSecretId: proxySecretId } : {}),
          },
        },
      );
      setProxyResult(JSON.stringify(res, null, 2));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Proxy call failed.");
    } finally {
      setProxyBusy(false);
    }
  }

  return (
    <div>
      <PageHeader
        title="MCP Servers & AI Agents Registry"
        description="Register MCP tool catalogs, pause servers instantaneously, test HTTP Vault-injected proxy calls, and quarantine agents."
      />

      {error ? (
        <div className="mb-4">
          <ErrorBanner message={error} onRetry={load} />
        </div>
      ) : null}

      {loading ? (
        <LoadingState label="Loading registry..." />
      ) : (
        <div className="space-y-8">
          <section className="space-y-4">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
              <Bot className="h-4 w-4 text-emerald-400" /> AI Agents ({agents.length})
            </h2>
            <div className="grid gap-4 md:grid-cols-3">
              {agents.map((a) => (
                <div key={a.id} className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="font-mono text-sm font-semibold text-zinc-100">{a.name}</div>
                      <div className="text-xs text-zinc-500">{a.framework}</div>
                    </div>
                    <StatusBadge value={a.status} />
                  </div>
                  <div className="mt-4 grid grid-cols-3 gap-2 rounded-lg bg-zinc-950 p-2.5 text-center font-mono text-xs">
                    <div>
                      <div className="text-[10px] text-zinc-500">RPM</div>
                      <div className="text-zinc-200">{a.rateLimitRpm}</div>
                    </div>
                    <div>
                      <div className="text-[10px] text-zinc-500">CALLS</div>
                      <div className="text-zinc-200">{a.totalCalls}</div>
                    </div>
                    <div>
                      <div className="text-[10px] text-zinc-500">BLOCKED</div>
                      <div className="text-rose-300">{a.blockedCalls}</div>
                    </div>
                  </div>
                  {a.status !== "retired" ? (
                    <button
                      type="button"
                      onClick={() => void toggleAgent(a)}
                      className={`mt-3 flex w-full items-center justify-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium ${
                        a.status === "quarantined"
                          ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300 hover:bg-emerald-500/25"
                          : "border-rose-500/40 bg-rose-500/10 text-rose-300 hover:bg-rose-500/20"
                      }`}
                    >
                      {a.status === "quarantined" ? (
                        <>
                          <RotateCcw className="h-3.5 w-3.5" /> Restore Agent
                        </>
                      ) : (
                        <>
                          <ShieldOff className="h-3.5 w-3.5" /> Quarantine Agent
                        </>
                      )}
                    </button>
                  ) : null}
                </div>
              ))}
            </div>

            <form
              onSubmit={registerAgent}
              className="grid gap-3 rounded-xl border border-zinc-800 bg-zinc-900/40 p-4 sm:grid-cols-5"
            >
              <input
                type="text"
                required
                placeholder="agent-slug (a-z, 0-9, -)"
                value={agentName}
                onChange={(e) => setAgentName(e.target.value)}
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
              />
              <input
                type="text"
                required
                placeholder="Framework"
                value={agentFramework}
                onChange={(e) => setAgentFramework(e.target.value)}
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-xs text-zinc-100"
              />
              <input
                type="email"
                required
                placeholder="Owner email"
                value={agentOwnerEmail}
                onChange={(e) => setAgentOwnerEmail(e.target.value)}
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-xs text-zinc-100"
              />
              <input
                type="number"
                min={1}
                max={10000}
                value={agentRpm}
                onChange={(e) => setAgentRpm(Number(e.target.value))}
                aria-label="Rate limit RPM"
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
              />
              <button
                type="submit"
                className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
              >
                <Plus className="h-3.5 w-3.5" /> Register Agent
              </button>
            </form>
          </section>

          <section className="space-y-4">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
              <Server className="h-4 w-4 text-emerald-400" /> MCP Servers ({servers.length})
            </h2>
            <div className="grid gap-4 md:grid-cols-2">
              {servers.map((s) => (
                <div key={s.id} className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="font-mono text-sm font-semibold text-zinc-100">{s.name}</div>
                      <div className="truncate font-mono text-[11px] text-zinc-500">
                        {s.transport} • {s.endpoint}
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <StatusBadge value={s.status} />
                      <button
                        type="button"
                        onClick={() => void toggleServerStatus(s)}
                        className="inline-flex items-center gap-1 rounded border border-zinc-700 px-2 py-1 text-[11px] text-zinc-200 hover:bg-zinc-800"
                      >
                        {s.status === "paused" ? (
                          <>
                            <PlayCircle className="h-3 w-3 text-emerald-400" /> Activate
                          </>
                        ) : (
                          <>
                            <PauseCircle className="h-3 w-3 text-amber-400" /> Pause
                          </>
                        )}
                      </button>
                    </div>
                  </div>
                  <p className="mt-2 text-xs text-zinc-400">{s.description || "No description."}</p>
                  <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap gap-1.5">
                      {s.tools.map((t) => (
                        <span
                          key={t.name}
                          className="rounded border border-zinc-700 bg-zinc-950 px-2 py-0.5 font-mono text-[11px] text-zinc-300"
                        >
                          {t.name} <span className="text-zinc-500">({t.baseRiskScore})</span>
                        </span>
                      ))}
                    </div>
                    {s.transport === "http" ? (
                      <button
                        type="button"
                        onClick={() => {
                          setProxyServerId(s.id);
                          setProxyTool(s.tools[0]?.name ?? "ping");
                          setProxyResult(null);
                        }}
                        className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/10 px-2 py-1 text-[11px] text-emerald-300 hover:bg-emerald-500/20"
                      >
                        <Send className="h-3 w-3" /> Test Proxy
                      </button>
                    ) : null}
                  </div>
                </div>
              ))}
            </div>

            {proxyServerId ? (
              <form
                onSubmit={runProxyTest}
                className="space-y-3 rounded-xl border border-emerald-500/30 bg-zinc-900/70 p-4"
              >
                <div className="flex items-center justify-between text-xs font-semibold text-emerald-300">
                  <span>Test HTTP MCP Proxy Call (with optional Vault Bearer injection)</span>
                  <button
                    type="button"
                    onClick={() => setProxyServerId(null)}
                    className="text-zinc-400 hover:text-zinc-100"
                  >
                    Close
                  </button>
                </div>
                <div className="grid gap-3 sm:grid-cols-3">
                  <input
                    type="text"
                    required
                    value={proxyTool}
                    onChange={(e) => setProxyTool(e.target.value)}
                    placeholder="Tool name"
                    className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
                  />
                  <select
                    value={proxySecretId}
                    onChange={(e) => setProxySecretId(e.target.value)}
                    className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
                  >
                    <option value="">No Vault Secret</option>
                    {vaultSecrets.map((vs) => (
                      <option key={vs.id} value={vs.id}>
                        Inject {vs.name}
                      </option>
                    ))}
                  </select>
                  <button
                    type="submit"
                    disabled={proxyBusy}
                    className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                  >
                    <Send className="h-3.5 w-3.5" /> {proxyBusy ? "Calling..." : "Send Proxy Call"}
                  </button>
                </div>
                <textarea
                  rows={2}
                  value={proxyArgs}
                  onChange={(e) => setProxyArgs(e.target.value)}
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 p-2.5 font-mono text-xs text-zinc-100"
                />
                {proxyResult ? (
                  <pre className="overflow-x-auto rounded-lg border border-zinc-800 bg-zinc-950 p-3 font-mono text-[11px] text-emerald-300">
                    {proxyResult}
                  </pre>
                ) : null}
              </form>
            ) : null}

            <form
              onSubmit={registerServer}
              className="grid gap-3 rounded-xl border border-zinc-800 bg-zinc-900/40 p-4 sm:grid-cols-6"
            >
              <input
                type="text"
                required
                placeholder="server-slug"
                value={serverName}
                onChange={(e) => setServerName(e.target.value)}
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
              />
              <select
                value={serverTransport}
                onChange={(e) => setServerTransport(e.target.value as "http" | "stdio" | "sandbox")}
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-xs text-zinc-100"
              >
                <option value="http">http</option>
                <option value="sandbox">sandbox</option>
                <option value="stdio">stdio</option>
              </select>
              <input
                type="text"
                required
                placeholder="Endpoint URL/URI"
                value={serverEndpoint}
                onChange={(e) => setServerEndpoint(e.target.value)}
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 sm:col-span-2"
              />
              <input
                type="text"
                placeholder="Initial tool name"
                value={serverToolName}
                onChange={(e) => setServerToolName(e.target.value)}
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
              />
              <button
                type="submit"
                className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
              >
                <Plus className="h-3.5 w-3.5" /> Add Server
              </button>
              <input
                type="text"
                placeholder="Optional description"
                value={serverDescription}
                onChange={(e) => setServerDescription(e.target.value)}
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-xs text-zinc-100 sm:col-span-6"
              />
            </form>
          </section>
        </div>
      )}
    </div>
  );
}
