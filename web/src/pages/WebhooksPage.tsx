import { useEffect, useState } from "react";
import { RotateCw } from "lucide-react";
import { apiFetch } from "../lib/api.js";
import { formatRelativeTime } from "../lib/format.js";
import { ErrorBanner, LoadingState, PageHeader, StatusBadge } from "../components/Ui.js";

interface EndpointItem {
  id: string;
  name: string;
  url: string;
  events: string[];
  enabled: boolean;
}

interface DeliveryItem {
  id: string;
  eventType: string;
  status: string;
  attempts: number;
  lastStatusCode: number | null;
  lastError: string | null;
  createdAt: string;
}

export function WebhooksPage() {
  const [endpoints, setEndpoints] = useState<EndpointItem[]>([]);
  const [deliveries, setDeliveries] = useState<DeliveryItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ endpoints: EndpointItem[]; deliveries: DeliveryItem[] }>(
        "/api/v1/webhooks",
      );
      setEndpoints(res.endpoints);
      setDeliveries(res.deliveries);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load webhooks.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function replay(id: string) {
    setError(null);
    try {
      await apiFetch(`/api/v1/webhooks/deliveries/${id}/replay`, { method: "POST" });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to replay delivery.");
    }
  }

  return (
    <div>
      <PageHeader
        title="Webhooks & Dead-Letter Queue (DLQ)"
        description="HMAC-SHA256 signed event delivery with SSRF defense, exponential backoff retries, and manual DLQ replay."
      />
      {error ? (
        <div className="mb-4">
          <ErrorBanner message={error} onRetry={load} />
        </div>
      ) : null}

      {loading ? (
        <LoadingState label="Loading webhook status..." />
      ) : (
        <div className="space-y-6">
          <div className="grid gap-4 md:grid-cols-2">
            {endpoints.map((ep) => (
              <div key={ep.id} className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="text-sm font-semibold text-zinc-100">{ep.name}</div>
                    <div className="font-mono text-[11px] text-zinc-500">{ep.url}</div>
                  </div>
                  <StatusBadge value={ep.enabled ? "active" : "revoked"} />
                </div>
                <div className="mt-3 flex flex-wrap gap-1.5">
                  {ep.events.map((ev) => (
                    <span
                      key={ev}
                      className="rounded border border-zinc-700 bg-zinc-950 px-2 py-0.5 font-mono text-[11px] text-emerald-300"
                    >
                      {ev}
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>

          <div className="overflow-x-auto rounded-xl border border-zinc-800 bg-zinc-900/50">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-zinc-800 bg-zinc-900 text-zinc-400">
                <tr>
                  <th className="px-4 py-3 font-medium">Event</th>
                  <th className="px-4 py-3 font-medium">Status</th>
                  <th className="px-4 py-3 font-medium">Attempts</th>
                  <th className="px-4 py-3 font-medium">Last Error</th>
                  <th className="px-4 py-3 font-medium">Created</th>
                  <th className="px-4 py-3 text-right font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {deliveries.map((d) => (
                  <tr key={d.id}>
                    <td className="px-4 py-3 font-mono text-zinc-200">{d.eventType}</td>
                    <td className="px-4 py-3">
                      <StatusBadge value={d.status} />
                    </td>
                    <td className="px-4 py-3 font-mono text-zinc-400">{d.attempts}</td>
                    <td className="px-4 py-3 text-zinc-400">{d.lastError ?? "—"}</td>
                    <td className="px-4 py-3 text-zinc-500">{formatRelativeTime(d.createdAt)}</td>
                    <td className="px-4 py-3 text-right">
                      {d.status === "dlq" || d.status === "retrying" ? (
                        <button
                          type="button"
                          onClick={() => void replay(d.id)}
                          className="inline-flex items-center gap-1 rounded border border-zinc-700 px-2.5 py-1 text-[11px] text-zinc-200 hover:bg-zinc-800"
                        >
                          <RotateCw className="h-3 w-3" /> Replay
                        </button>
                      ) : (
                        "—"
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
