import { useEffect, useState, type FormEvent } from "react";
import { Play, Plus, Trash2 } from "lucide-react";
import { apiFetch } from "../lib/api.js";
import { ErrorBanner, LoadingState, PageHeader, RiskPill, StatusBadge } from "../components/Ui.js";

interface PolicyItem {
  id: string;
  name: string;
  description: string;
  priority: number;
  enabled: boolean;
  action: "ALLOW" | "DENY" | "REQUIRE_APPROVAL" | "REDACT";
  matchServerGlob: string;
  matchToolGlob: string;
  minRiskScore: number;
  hitCount: number;
}

interface SimOutcome {
  decision: string;
  trace: {
    traceId: string;
    riskScore: number;
    reason: string;
    dlpFindings: Array<{ kind: string; path: string }>;
    redactedArgs: Record<string, unknown>;
    latencyMs: number;
  };
  approval: { id: string } | null;
}

export function PoliciesPage({ onPendingRefresh }: { onPendingRefresh: () => void }) {
  const [policies, setPolicies] = useState<PolicyItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Create policy form
  const [name, setName] = useState("");
  const [action, setAction] = useState<PolicyItem["action"]>("REQUIRE_APPROVAL");
  const [priority, setPriority] = useState(40);
  const [matchServerGlob, setMatchServerGlob] = useState("*");
  const [matchToolGlob, setMatchToolGlob] = useState("*");
  const [minRiskScore, setMinRiskScore] = useState(50);

  // Sandbox simulator form
  const [agentName, setAgentName] = useState("release-copilot");
  const [serverName, setServerName] = useState("shell-runner-mcp");
  const [toolName, setToolName] = useState("shell_exec");
  const [argsText, setArgsText] = useState('{"command":"rm -rf /var/lib/data"}');
  const [dryRun, setDryRun] = useState(true);
  const [simResult, setSimResult] = useState<SimOutcome | null>(null);
  const [simBusy, setSimBusy] = useState(false);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ policies: PolicyItem[] }>("/api/v1/policies");
      setPolicies(res.policies);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load policies.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function createPolicy(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await apiFetch("/api/v1/policies", {
        method: "POST",
        body: {
          name,
          action,
          priority,
          matchServerGlob,
          matchToolGlob,
          minRiskScore,
          enabled: true,
        },
      });
      setName("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create policy.");
    }
  }

  async function togglePolicy(p: PolicyItem) {
    setError(null);
    try {
      await apiFetch(`/api/v1/policies/${p.id}`, {
        method: "PATCH",
        body: { enabled: !p.enabled },
      });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to toggle policy.");
    }
  }

  async function deletePolicy(id: string) {
    setError(null);
    try {
      await apiFetch(`/api/v1/policies/${id}`, { method: "DELETE" });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete policy.");
    }
  }

  async function runSimulator(e: FormEvent) {
    e.preventDefault();
    setSimBusy(true);
    setError(null);
    try {
      const parsedArgs = JSON.parse(argsText) as Record<string, unknown>;
      const outcome = await apiFetch<SimOutcome>("/api/v1/simulator/evaluate", {
        method: "POST",
        body: { agentName, serverName, toolName, arguments: parsedArgs, dryRun },
      });
      setSimResult(outcome);
      if (!dryRun) {
        await load();
        onPendingRefresh();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Simulation failed.");
    } finally {
      setSimBusy(false);
    }
  }

  return (
    <div>
      <PageHeader
        title="Policy Engine & Live Simulator"
        description="Author priority-ordered security rules and test any MCP tool call through the live 5-stage pipeline."
      />

      {error ? (
        <div className="mb-4">
          <ErrorBanner message={error} onRetry={load} />
        </div>
      ) : null}

      <div className="grid gap-6 xl:grid-cols-5">
        <div className="space-y-4 xl:col-span-3">
          {loading ? (
            <LoadingState label="Loading policies..." />
          ) : (
            <div className="space-y-3">
              {policies.map((p) => (
                <div
                  key={p.id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800 bg-zinc-900/60 p-4"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[11px] text-zinc-500">#{p.priority}</span>
                      <span className="text-sm font-medium text-zinc-100">{p.name}</span>
                      <StatusBadge value={p.action} />
                    </div>
                    <div className="mt-1 font-mono text-[11px] text-zinc-400">
                      server={p.matchServerGlob} • tool={p.matchToolGlob} • minRisk={p.minRiskScore}{" "}
                      • hits={p.hitCount}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => void togglePolicy(p)}
                      className={`rounded-lg border px-2.5 py-1 text-xs font-medium ${
                        p.enabled
                          ? "border-emerald-500/30 bg-emerald-500/15 text-emerald-300"
                          : "border-zinc-700 bg-zinc-800 text-zinc-400"
                      }`}
                    >
                      {p.enabled ? "Enabled" : "Paused"}
                    </button>
                    <button
                      type="button"
                      aria-label={`Delete ${p.name}`}
                      onClick={() => void deletePolicy(p.id)}
                      className="rounded-lg border border-zinc-800 p-1.5 text-zinc-500 hover:border-rose-500/40 hover:text-rose-300"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}

          <form
            onSubmit={createPolicy}
            className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4 space-y-3"
          >
            <div className="flex items-center gap-2 text-xs font-semibold text-zinc-200">
              <Plus className="h-4 w-4 text-emerald-400" /> Add Policy Rule
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <input
                type="text"
                required
                placeholder="Policy name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-xs text-zinc-100 outline-none focus:border-emerald-500"
              />
              <select
                value={action}
                onChange={(e) => setAction(e.target.value as PolicyItem["action"])}
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-xs text-zinc-100 outline-none focus:border-emerald-500"
              >
                <option value="DENY">DENY</option>
                <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
                <option value="REDACT">REDACT</option>
                <option value="ALLOW">ALLOW</option>
              </select>
              <input
                type="text"
                placeholder="Server glob (*)"
                value={matchServerGlob}
                onChange={(e) => setMatchServerGlob(e.target.value)}
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
              />
              <input
                type="text"
                placeholder="Tool glob (*refund*|*delete*)"
                value={matchToolGlob}
                onChange={(e) => setMatchToolGlob(e.target.value)}
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
              />
              <input
                type="number"
                min={1}
                max={10000}
                value={priority}
                onChange={(e) => setPriority(Number(e.target.value))}
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
                aria-label="Priority"
              />
              <input
                type="number"
                min={0}
                max={100}
                value={minRiskScore}
                onChange={(e) => setMinRiskScore(Number(e.target.value))}
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
                aria-label="Minimum risk score"
              />
            </div>
            <button
              type="submit"
              className="rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
            >
              Create Policy
            </button>
          </form>
        </div>

        <div className="xl:col-span-2">
          <form
            onSubmit={runSimulator}
            className="sticky top-20 space-y-3 rounded-xl border border-zinc-800 bg-zinc-900/70 p-5"
          >
            <h2 className="text-sm font-semibold text-zinc-100">Sandbox Invocation Simulator</h2>
            <p className="text-xs text-zinc-400">
              Test how AgentGate evaluates, redacts, denies, or queues an MCP tool call.
            </p>
            <div className="grid gap-2">
              <label className="text-[11px] text-zinc-400">Agent Name</label>
              <input
                value={agentName}
                onChange={(e) => setAgentName(e.target.value)}
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
              />
              <label className="text-[11px] text-zinc-400">Server Name</label>
              <input
                value={serverName}
                onChange={(e) => setServerName(e.target.value)}
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
              />
              <label className="text-[11px] text-zinc-400">Tool Name</label>
              <input
                value={toolName}
                onChange={(e) => setToolName(e.target.value)}
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
              />
              <label className="text-[11px] text-zinc-400">JSON Arguments</label>
              <textarea
                rows={4}
                value={argsText}
                onChange={(e) => setArgsText(e.target.value)}
                className="rounded-lg border border-zinc-700 bg-zinc-950 p-3 font-mono text-xs text-zinc-100"
              />
              <label className="flex items-center gap-2 text-xs text-zinc-300">
                <input
                  type="checkbox"
                  checked={dryRun}
                  onChange={(e) => setDryRun(e.target.checked)}
                />
                Dry run (skip DB trace &amp; approval queue writes)
              </label>
            </div>
            <button
              type="submit"
              disabled={simBusy}
              className="flex w-full items-center justify-center gap-2 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" /> {simBusy ? "Evaluating..." : "Run Pipeline"}
            </button>

            {simResult ? (
              <div className="mt-4 space-y-2 rounded-lg border border-zinc-800 bg-zinc-950 p-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <StatusBadge value={simResult.decision} />
                  <RiskPill score={simResult.trace.riskScore} />
                </div>
                <p className="text-zinc-300">{simResult.trace.reason}</p>
                <div className="font-mono text-[11px] text-zinc-500">
                  {simResult.trace.latencyMs} ms • {simResult.trace.dlpFindings.length} DLP
                  finding(s)
                  {simResult.approval ? ` • queued ${simResult.approval.id.slice(0, 8)}` : ""}
                </div>
                <pre className="overflow-x-auto rounded border border-zinc-800 bg-zinc-900 p-2 font-mono text-[10px] text-zinc-300">
                  {JSON.stringify(simResult.trace.redactedArgs, null, 2)}
                </pre>
              </div>
            ) : null}
          </form>
        </div>
      </div>
    </div>
  );
}
