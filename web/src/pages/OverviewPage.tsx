import { useEffect, useState } from "react";
import {
  Activity,
  Ban,
  Clock,
  DollarSign,
  EyeOff,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { apiFetch } from "../lib/api.js";
import { formatRelativeTime, formatShortHash, formatUsd } from "../lib/format.js";
import {
  RiskDistributionBars,
  TrafficTimelineChart,
  type TimelineBucket,
} from "../components/Charts.js";
import {
  ErrorBanner,
  KpiCard,
  LoadingState,
  PageHeader,
  RiskPill,
  StatusBadge,
} from "../components/Ui.js";
import type { NavRoute } from "../components/Layout.js";

interface OverviewData {
  kpis: {
    totalCalls: number;
    blockedCalls: number;
    pendingApprovals: number;
    dlpRedactions: number;
    avgLatencyMs: number;
    p95LatencyMs: number;
    totalCostUsd: number;
    activeAgents: number;
    quarantinedAgents: number;
    activeServers: number;
    activePolicies: number;
  };
  riskBuckets: Array<{ label: string; count: number; color: string }>;
  timeline: TimelineBucket[];
  topPolicies: Array<{
    id: string;
    name: string;
    action: string;
    hitCount: number;
    enabled: boolean;
  }>;
  recentTraces: Array<{
    id: string;
    traceId: string;
    agentName: string;
    serverName: string;
    toolName: string;
    decision: string;
    riskScore: number;
    latencyMs: number;
    createdAt: string;
  }>;
  auditIntegrity: {
    valid: boolean;
    totalEntries: number;
    latestHash: string;
  };
}

export function OverviewPage({
  onNavigate,
  onPendingCount,
}: {
  onNavigate: (r: NavRoute) => void;
  onPendingCount: (n: number) => void;
}) {
  const [data, setData] = useState<OverviewData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<OverviewData>("/api/v1/dashboard/overview");
      setData(res);
      onPendingCount(res.kpis.pendingApprovals);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load overview.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  if (loading && !data) return <LoadingState label="Loading security overview..." />;
  if (error && !data) return <ErrorBanner message={error} onRetry={load} />;
  if (!data) return null;

  return (
    <div>
      <PageHeader
        title="Security & Observability Overview"
        description="Real-time posture across MCP servers, policy evaluations, HITL queues, and hash-chain integrity."
        actions={
          <button
            type="button"
            onClick={load}
            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:border-zinc-700"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
        }
      />

      {error ? (
        <div className="mb-4">
          <ErrorBanner message={error} onRetry={load} />
        </div>
      ) : null}

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard
          label="Intercepted Calls"
          value={data.kpis.totalCalls}
          hint={`${data.kpis.activeAgents} active • ${data.kpis.quarantinedAgents} quarantined`}
          icon={<Activity className="h-4 w-4" />}
        />
        <KpiCard
          label="Blocked / Denied"
          value={data.kpis.blockedCalls}
          hint={`${data.kpis.dlpRedactions} DLP redactions`}
          icon={<Ban className="h-4 w-4" />}
          tone={data.kpis.blockedCalls > 0 ? "bad" : "good"}
        />
        <KpiCard
          label="Pending HITL Approvals"
          value={data.kpis.pendingApprovals}
          hint="High-risk mutations awaiting sign-off"
          icon={<ShieldAlert className="h-4 w-4" />}
          tone={data.kpis.pendingApprovals > 0 ? "warn" : "good"}
        />
        <KpiCard
          label="Gateway Latency (p95)"
          value={`${data.kpis.p95LatencyMs} ms`}
          hint={`avg ${data.kpis.avgLatencyMs} ms • est. ${formatUsd(data.kpis.totalCostUsd)}`}
          icon={<Clock className="h-4 w-4" />}
          tone="good"
        />
      </div>

      <div className="mt-6 grid gap-4 lg:grid-cols-3">
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-5 lg:col-span-2">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-zinc-100">24-Hour Decision Timeline (UTC)</h2>
            <span className="font-mono text-xs text-zinc-500">
              {data.kpis.activeServers} MCP servers
            </span>
          </div>
          <TrafficTimelineChart data={data.timeline} />
        </div>

        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-5">
          <h2 className="mb-4 text-sm font-semibold text-zinc-100">Risk Score Distribution</h2>
          <RiskDistributionBars buckets={data.riskBuckets} />

          <div className="mt-5 rounded-lg border border-zinc-800 bg-zinc-950 p-3">
            <div className="flex items-center justify-between text-xs">
              <span className="inline-flex items-center gap-1.5 text-zinc-300">
                <ShieldCheck
                  className={`h-4 w-4 ${data.auditIntegrity.valid ? "text-emerald-400" : "text-rose-400"}`}
                />
                Audit Chain
              </span>
              <span
                className={`font-mono text-[11px] ${data.auditIntegrity.valid ? "text-emerald-300" : "text-rose-300"}`}
              >
                {data.auditIntegrity.valid ? "VERIFIED" : "TAMPERED"}
              </span>
            </div>
            <div className="mt-1.5 font-mono text-[10px] text-zinc-500">
              {data.auditIntegrity.totalEntries} entries •{" "}
              {formatShortHash(data.auditIntegrity.latestHash)}
            </div>
          </div>
        </div>
      </div>

      <div className="mt-6 grid gap-4 lg:grid-cols-3">
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-5 lg:col-span-2">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-zinc-100">Recent Tool Invocations</h2>
            <button
              type="button"
              onClick={() => onNavigate("traces")}
              className="text-xs font-medium text-emerald-400 hover:text-emerald-300"
            >
              View all traces →
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-zinc-800 text-zinc-500">
                <tr>
                  <th className="py-2 pr-3 font-medium">Agent / Tool</th>
                  <th className="py-2 pr-3 font-medium">Decision</th>
                  <th className="py-2 pr-3 font-medium">Risk</th>
                  <th className="py-2 pr-3 font-medium">Latency</th>
                  <th className="py-2 font-medium text-right">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {data.recentTraces.map((tr) => (
                  <tr key={tr.id} className="hover:bg-zinc-800/30">
                    <td className="py-2.5 pr-3">
                      <div className="font-mono text-zinc-200">{tr.toolName}</div>
                      <div className="text-[11px] text-zinc-500">
                        {tr.agentName} → {tr.serverName}
                      </div>
                    </td>
                    <td className="py-2.5 pr-3">
                      <StatusBadge value={tr.decision} />
                    </td>
                    <td className="py-2.5 pr-3">
                      <RiskPill score={tr.riskScore} />
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-zinc-400">{tr.latencyMs} ms</td>
                    <td className="py-2.5 text-right text-zinc-500">
                      {formatRelativeTime(tr.createdAt)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-5">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-zinc-100">Top Triggered Policies</h2>
            <button
              type="button"
              onClick={() => onNavigate("policies")}
              className="text-xs font-medium text-emerald-400 hover:text-emerald-300"
            >
              Manage →
            </button>
          </div>
          <div className="space-y-2.5">
            {data.topPolicies.map((p) => (
              <div key={p.id} className="rounded-lg border border-zinc-800 bg-zinc-950/70 p-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="text-xs font-medium text-zinc-200">{p.name}</div>
                  <span className="font-mono text-xs text-zinc-400">{p.hitCount}</span>
                </div>
                <div className="mt-2 flex items-center justify-between">
                  <StatusBadge value={p.action} />
                  <span className="text-[10px] text-zinc-500">
                    {p.enabled ? "Enabled" : "Paused"}
                  </span>
                </div>
              </div>
            ))}
          </div>
          <div className="mt-4 flex items-center gap-4 text-[11px] text-zinc-500">
            <span className="inline-flex items-center gap-1">
              <EyeOff className="h-3.5 w-3.5" /> {data.kpis.dlpRedactions} DLP
            </span>
            <span className="inline-flex items-center gap-1">
              <DollarSign className="h-3.5 w-3.5" /> {formatUsd(data.kpis.totalCostUsd)}
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}
