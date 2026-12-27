import { useEffect, useState } from "react";
import { ShieldOff, RotateCcw, Server, Bot } from "lucide-react";
import { apiFetch } from "../lib/api.js";
import { ErrorBanner, LoadingState, PageHeader, StatusBadge } from "../components/Ui.js";

interface ServerItem {
  id: string;
  name: string;
  transport: string;
  endpoint: string;
  description: string;
  status: string;
  tools: Array<{ name: string; riskLevel: string; baseRiskScore: number }>;
}

interface AgentItem {
  id: string;
  name: string;
  framework: string;
  ownerEmail: string;
  roleScope: string;
  status: string;
  rateLimitRpm: number;
  totalCalls: number;
  blockedCalls: number;
}

export function RegistryPage() {
  const [servers, setServers] = useState<ServerItem[]>([]);
  const [agents, setAgents] = useState<AgentItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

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

  return (
    <div>
      <PageHeader
        title="MCP Servers & AI Agents Registry"
        description="Inspect connected MCP tool catalogs, monitor agent traffic, and quarantine compromised agents immediately."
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
          <section>
            <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-zinc-100">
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
                      <div className="text-zinc-500 text-[10px]">RPM</div>
                      <div className="text-zinc-200">{a.rateLimitRpm}</div>
                    </div>
                    <div>
                      <div className="text-zinc-500 text-[10px]">CALLS</div>
                      <div className="text-zinc-200">{a.totalCalls}</div>
                    </div>
                    <div>
                      <div className="text-zinc-500 text-[10px]">BLOCKED</div>
                      <div className="text-rose-300">{a.blockedCalls}</div>
                    </div>
                  </div>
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
                </div>
              ))}
            </div>
          </section>

          <section>
            <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-zinc-100">
              <Server className="h-4 w-4 text-emerald-400" /> MCP Servers ({servers.length})
            </h2>
            <div className="grid gap-4 md:grid-cols-2">
              {servers.map((s) => (
                <div key={s.id} className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="font-mono text-sm font-semibold text-zinc-100">{s.name}</div>
                      <div className="font-mono text-[11px] text-zinc-500">
                        {s.transport} • {s.endpoint}
                      </div>
                    </div>
                    <StatusBadge value={s.status} />
                  </div>
                  <p className="mt-2 text-xs text-zinc-400">{s.description}</p>
                  <div className="mt-3 flex flex-wrap gap-1.5">
                    {s.tools.map((t) => (
                      <span
                        key={t.name}
                        className="rounded border border-zinc-700 bg-zinc-950 px-2 py-0.5 font-mono text-[11px] text-zinc-300"
                      >
                        {t.name} <span className="text-zinc-500">({t.baseRiskScore})</span>
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
