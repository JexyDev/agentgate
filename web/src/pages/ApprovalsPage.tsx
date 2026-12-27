import { useEffect, useState } from "react";
import { Check, RefreshCw, XCircle } from "lucide-react";
import { apiFetch } from "../lib/api.js";
import { formatRelativeTime } from "../lib/format.js";
import {
  EmptyState,
  ErrorBanner,
  LoadingState,
  PageHeader,
  RiskPill,
  StatusBadge,
} from "../components/Ui.js";

interface ApprovalItem {
  id: string;
  traceId: string;
  agentName: string;
  serverName: string;
  toolName: string;
  riskScore: number;
  matchedPolicyName: string;
  reason: string;
  redactedArgs: Record<string, unknown>;
  status: string;
  reviewerEmail: string | null;
  reviewNote: string | null;
  executionResult: Record<string, unknown> | null;
  expiresAt: string;
  createdAt: string;
}

export function ApprovalsPage({ onPendingCount }: { onPendingCount: (n: number) => void }) {
  const [approvals, setApprovals] = useState<ApprovalItem[]>([]);
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ approvals: ApprovalItem[] }>("/api/v1/approvals");
      setApprovals(res.approvals);
      onPendingCount(res.approvals.filter((a) => a.status === "pending").length);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load approval queue.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function decide(id: string, action: "approve" | "reject") {
    const note = (notes[id] ?? "").trim();
    if (note.length < 4) {
      setError("Please enter a reviewer note (at least 4 characters) before deciding.");
      return;
    }
    setBusyId(id);
    setError(null);
    try {
      await apiFetch(`/api/v1/approvals/${id}/${action}`, {
        method: "POST",
        body: { note },
      });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to ${action} request.`);
    } finally {
      setBusyId(null);
    }
  }

  const pending = approvals.filter((a) => a.status === "pending");
  const history = approvals.filter((a) => a.status !== "pending");

  return (
    <div>
      <PageHeader
        title="Human-in-the-Loop (HITL) Approvals"
        description="Review high-risk MCP mutations intercepted by policy before they execute upstream."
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

      {error ? (
        <div className="mb-4">
          <ErrorBanner message={error} onRetry={load} />
        </div>
      ) : null}

      {loading ? (
        <LoadingState label="Loading approval queue..." />
      ) : (
        <div className="space-y-6">
          <section>
            <h2 className="mb-3 text-sm font-semibold text-amber-300">
              Pending Decisions ({pending.length})
            </h2>
            {pending.length === 0 ? (
              <EmptyState
                title="Queue is clear"
                description="No high-risk tool invocations are currently waiting for human sign-off."
              />
            ) : (
              <div className="space-y-4">
                {pending.map((item) => (
                  <div
                    key={item.id}
                    className="rounded-xl border border-amber-500/30 bg-zinc-900/70 p-5"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div>
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-sm font-semibold text-zinc-100">
                            {item.serverName}.{item.toolName}
                          </span>
                          <RiskPill score={item.riskScore} />
                          <StatusBadge value={item.status} />
                        </div>
                        <p className="mt-1 text-xs text-zinc-400">
                          Agent <span className="font-mono text-zinc-200">{item.agentName}</span> •
                          Policy: <span className="text-zinc-200">{item.matchedPolicyName}</span> •
                          Expires {formatRelativeTime(item.expiresAt)}
                        </p>
                      </div>
                      <span className="font-mono text-[11px] text-zinc-500">{item.traceId}</span>
                    </div>

                    <p className="mt-3 text-xs text-zinc-300">{item.reason}</p>
                    <pre className="mt-3 overflow-x-auto rounded-lg border border-zinc-800 bg-zinc-950 p-3 font-mono text-[11px] text-zinc-300">
                      {JSON.stringify(item.redactedArgs, null, 2)}
                    </pre>

                    <div className="mt-4 flex flex-wrap gap-2">
                      <input
                        type="text"
                        placeholder="Mandatory reviewer justification (min 4 chars)..."
                        value={notes[item.id] ?? ""}
                        onChange={(e) =>
                          setNotes((prev) => ({ ...prev, [item.id]: e.target.value }))
                        }
                        className="min-w-[240px] flex-1 rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-xs text-zinc-100 outline-none focus:border-emerald-500"
                      />
                      <button
                        type="button"
                        disabled={busyId === item.id}
                        onClick={() => void decide(item.id, "approve")}
                        className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                      >
                        <Check className="h-3.5 w-3.5" /> Approve &amp; Execute
                      </button>
                      <button
                        type="button"
                        disabled={busyId === item.id}
                        onClick={() => void decide(item.id, "reject")}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/15 px-3.5 py-2 text-xs font-semibold text-rose-200 hover:bg-rose-500/25 disabled:opacity-50"
                      >
                        <XCircle className="h-3.5 w-3.5" /> Reject
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section>
            <h2 className="mb-3 text-sm font-semibold text-zinc-200">
              Decision History ({history.length})
            </h2>
            {history.length === 0 ? (
              <EmptyState
                title="No historical decisions yet"
                description="Approved, rejected, and expired items will appear here."
              />
            ) : (
              <div className="overflow-x-auto rounded-xl border border-zinc-800 bg-zinc-900/50">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-zinc-800 bg-zinc-900 text-zinc-400">
                    <tr>
                      <th className="px-4 py-3 font-medium">Tool</th>
                      <th className="px-4 py-3 font-medium">Status</th>
                      <th className="px-4 py-3 font-medium">Reviewer</th>
                      <th className="px-4 py-3 font-medium">Note</th>
                      <th className="px-4 py-3 text-right font-medium">Created</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/70">
                    {history.map((item) => (
                      <tr key={item.id}>
                        <td className="px-4 py-3 font-mono text-zinc-200">
                          {item.serverName}.{item.toolName}
                        </td>
                        <td className="px-4 py-3">
                          <StatusBadge value={item.status} />
                        </td>
                        <td className="px-4 py-3 font-mono text-zinc-400">
                          {item.reviewerEmail ?? "—"}
                        </td>
                        <td className="px-4 py-3 text-zinc-300">{item.reviewNote ?? "—"}</td>
                        <td className="px-4 py-3 text-right text-zinc-500">
                          {formatRelativeTime(item.createdAt)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
