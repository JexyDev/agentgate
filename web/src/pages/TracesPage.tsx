import { useEffect, useState } from "react";
import { Search, RefreshCw } from "lucide-react";
import { apiFetch } from "../lib/api.js";
import { formatRelativeTime } from "../lib/format.js";
import {
  Drawer,
  EmptyState,
  ErrorBanner,
  LoadingState,
  PageHeader,
  RiskPill,
  StatusBadge,
} from "../components/Ui.js";

interface TraceItem {
  id: string;
  traceId: string;
  spanId: string;
  agentName: string;
  serverName: string;
  toolName: string;
  decision: string;
  riskScore: number;
  matchedPolicyName: string | null;
  reason: string;
  dlpFindings: Array<{ kind: string; path: string; severity: string; preview: string }>;
  redactedArgs: Record<string, unknown>;
  redactedResult: Record<string, unknown> | null;
  pipelineSpans: Array<{ stage: string; status: string; durationMs: number; detail: string }>;
  latencyMs: number;
  estimatedCostUsd: number;
  createdAt: string;
}

export function TracesPage() {
  const [traces, setTraces] = useState<TraceItem[]>([]);
  const [search, setSearch] = useState("");
  const [decision, setDecision] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<TraceItem | null>(null);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const qs = new URLSearchParams();
      if (search.trim()) qs.set("search", search.trim());
      if (decision) qs.set("decision", decision);
      const res = await apiFetch<{ traces: TraceItem[] }>(`/api/v1/traces?${qs.toString()}`);
      setTraces(res.traces);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load traces.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, [decision]);

  return (
    <div>
      <PageHeader
        title="Live Traces & Waterfall Explorer"
        description="Inspect every intercepted MCP call, 5-stage pipeline latency spans, DLP redactions, and matched policy decisions."
        actions={
          <button
            type="button"
            onClick={load}
            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:border-zinc-700"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </button>
        }
      />

      <div className="mb-4 flex flex-wrap gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-zinc-500" />
          <input
            type="text"
            placeholder="Filter by agent, server, tool, or reason..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") void load();
            }}
            className="w-full rounded-lg border border-zinc-800 bg-zinc-900 py-2 pl-9 pr-3 text-xs text-zinc-100 outline-none focus:border-emerald-500"
          />
        </div>
        <select
          value={decision}
          onChange={(e) => setDecision(e.target.value)}
          className="rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-200 outline-none focus:border-emerald-500"
        >
          <option value="">All Decisions</option>
          <option value="ALLOW">ALLOW</option>
          <option value="REDACT">REDACT</option>
          <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
          <option value="DENY">DENY</option>
          <option value="RATE_LIMITED">RATE_LIMITED</option>
          <option value="QUARANTINED">QUARANTINED</option>
        </select>
        <button
          type="button"
          onClick={load}
          className="rounded-lg bg-zinc-800 px-3 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-700"
        >
          Apply
        </button>
      </div>

      {error ? (
        <div className="mb-4">
          <ErrorBanner message={error} onRetry={load} />
        </div>
      ) : null}

      {loading ? (
        <LoadingState label="Loading trace explorer..." />
      ) : traces.length === 0 ? (
        <EmptyState
          title="No traces match filters"
          description="Run a tool invocation in Policies & Sim or clear your search filter."
        />
      ) : (
        <div className="overflow-x-auto rounded-xl border border-zinc-800 bg-zinc-900/50">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-zinc-800 bg-zinc-900 text-zinc-400">
              <tr>
                <th className="px-4 py-3 font-medium">Trace ID</th>
                <th className="px-4 py-3 font-medium">Agent → Server.Tool</th>
                <th className="px-4 py-3 font-medium">Decision</th>
                <th className="px-4 py-3 font-medium">Risk</th>
                <th className="px-4 py-3 font-medium">DLP</th>
                <th className="px-4 py-3 font-medium">Latency</th>
                <th className="px-4 py-3 text-right font-medium">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/70">
              {traces.map((tr) => (
                <tr
                  key={tr.id}
                  onClick={() => setSelected(tr)}
                  className="cursor-pointer transition-colors hover:bg-zinc-800/40"
                >
                  <td className="px-4 py-3 font-mono text-emerald-400">{tr.traceId}</td>
                  <td className="px-4 py-3">
                    <div className="font-mono text-zinc-100">
                      {tr.serverName}.{tr.toolName}
                    </div>
                    <div className="text-[11px] text-zinc-500">{tr.agentName}</div>
                  </td>
                  <td className="px-4 py-3">
                    <StatusBadge value={tr.decision} />
                  </td>
                  <td className="px-4 py-3">
                    <RiskPill score={tr.riskScore} />
                  </td>
                  <td className="px-4 py-3 font-mono text-zinc-400">{tr.dlpFindings.length}</td>
                  <td className="px-4 py-3 font-mono text-zinc-400">{tr.latencyMs} ms</td>
                  <td className="px-4 py-3 text-right text-zinc-500">
                    {formatRelativeTime(tr.createdAt)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <Drawer
        open={selected !== null}
        title={selected ? `Trace ${selected.traceId}` : "Trace"}
        onClose={() => setSelected(null)}
      >
        {selected ? (
          <div className="space-y-5 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge value={selected.decision} />
              <RiskPill score={selected.riskScore} />
              <span className="font-mono text-zinc-400">{selected.latencyMs} ms total</span>
            </div>
            <div className="rounded-lg border border-zinc-800 bg-zinc-900 p-3">
              <div className="text-zinc-500">Decision Reason</div>
              <div className="mt-1 text-zinc-200">{selected.reason}</div>
            </div>

            <div>
              <h3 className="mb-2 font-semibold text-zinc-200">5-Stage Pipeline Waterfall</h3>
              <div className="space-y-2">
                {selected.pipelineSpans.map((span) => {
                  const pct = Math.max(
                    8,
                    Math.min(100, (span.durationMs / Math.max(0.1, selected.latencyMs)) * 100),
                  );
                  const barColor =
                    span.status === "blocked"
                      ? "bg-rose-500"
                      : span.status === "warn"
                        ? "bg-amber-500"
                        : "bg-emerald-500";
                  return (
                    <div
                      key={span.stage}
                      className="rounded-lg border border-zinc-800 bg-zinc-900/70 p-2.5"
                    >
                      <div className="flex justify-between font-mono text-[11px]">
                        <span className="text-zinc-200">{span.stage}</span>
                        <span className="text-zinc-400">{span.durationMs} ms</span>
                      </div>
                      <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-zinc-800">
                        <div
                          className={`h-full rounded-full ${barColor}`}
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                      <div className="mt-1 text-[11px] text-zinc-500">{span.detail}</div>
                    </div>
                  );
                })}
              </div>
            </div>

            {selected.dlpFindings.length > 0 ? (
              <div>
                <h3 className="mb-2 font-semibold text-amber-300">DLP Redaction Findings</h3>
                <div className="space-y-1.5">
                  {selected.dlpFindings.map((f, idx) => (
                    <div
                      key={`${f.kind}-${idx}`}
                      className="flex items-center justify-between rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 font-mono text-[11px] text-amber-200"
                    >
                      <span>
                        {f.kind} ({f.path || "root"})
                      </span>
                      <span>{f.severity}</span>
                    </div>
                  ))}
                </div>
              </div>
            ) : null}

            <div>
              <h3 className="mb-1.5 font-semibold text-zinc-200">Redacted Arguments</h3>
              <pre className="overflow-x-auto rounded-lg border border-zinc-800 bg-zinc-900 p-3 font-mono text-[11px] text-zinc-300">
                {JSON.stringify(selected.redactedArgs, null, 2)}
              </pre>
            </div>

            {selected.redactedResult ? (
              <div>
                <h3 className="mb-1.5 font-semibold text-zinc-200">Redacted Upstream Result</h3>
                <pre className="overflow-x-auto rounded-lg border border-zinc-800 bg-zinc-900 p-3 font-mono text-[11px] text-emerald-300">
                  {JSON.stringify(selected.redactedResult, null, 2)}
                </pre>
              </div>
            ) : null}
          </div>
        ) : null}
      </Drawer>
    </div>
  );
}
