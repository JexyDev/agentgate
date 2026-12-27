import { useEffect, useState, type FormEvent } from "react";
import { Plus, RotateCw, Trash2 } from "lucide-react";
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

const ALL_EVENTS = [
  "policy.denied",
  "approval.created",
  "approval.approved",
  "approval.rejected",
  "approval.executed",
  "agent.quarantined",
  "dlp.redacted",
] as const;

export function WebhooksPage() {
  const [endpoints, setEndpoints] = useState<EndpointItem[]>([]);
  const [deliveries, setDeliveries] = useState<DeliveryItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [name, setName] = useState("");
  const [url, setUrl] = useState("https://hooks.example.com/agentgate");
  const [selectedEvents, setSelectedEvents] = useState<string[]>([
    "policy.denied",
    "approval.created",
  ]);
  const [secretPreview, setSecretPreview] = useState<string | null>(null);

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

  function toggleEvent(ev: string) {
    setSelectedEvents((prev) =>
      prev.includes(ev) ? prev.filter((item) => item !== ev) : [...prev, ev],
    );
  }

  async function createEndpoint(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setSecretPreview(null);
    if (selectedEvents.length === 0) {
      setError("Select at least one webhook event.");
      return;
    }
    try {
      const res = await apiFetch<{ signingSecretPreview: string }>("/api/v1/webhooks", {
        method: "POST",
        body: { name: name.trim(), url: url.trim(), events: selectedEvents },
      });
      setSecretPreview(res.signingSecretPreview);
      setName("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create webhook endpoint.");
    }
  }

  async function deleteEndpoint(id: string) {
    setError(null);
    try {
      await apiFetch(`/api/v1/webhooks/${id}`, { method: "DELETE" });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete webhook endpoint.");
    }
  }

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

      <form
        onSubmit={createEndpoint}
        className="mb-6 space-y-3 rounded-xl border border-zinc-800 bg-zinc-900/50 p-4"
      >
        <div className="grid gap-3 sm:grid-cols-3">
          <input
            type="text"
            required
            placeholder="Endpoint label (e.g. PagerDuty SOC)"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-xs text-zinc-100"
          />
          <input
            type="url"
            required
            placeholder="https://hooks.example.com/..."
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
          />
          <button
            type="submit"
            className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
          >
            <Plus className="h-3.5 w-3.5" /> Add Webhook Endpoint
          </button>
        </div>
        <div className="flex flex-wrap gap-2">
          {ALL_EVENTS.map((ev) => {
            const checked = selectedEvents.includes(ev);
            return (
              <button
                key={ev}
                type="button"
                onClick={() => toggleEvent(ev)}
                className={`rounded border px-2 py-1 font-mono text-[11px] ${
                  checked
                    ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                    : "border-zinc-700 bg-zinc-950 text-zinc-400 hover:text-zinc-200"
                }`}
              >
                {ev}
              </button>
            );
          })}
        </div>
        {secretPreview ? (
          <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 font-mono text-xs text-emerald-200">
            Webhook registered. Signing secret preview: {secretPreview}
          </div>
        ) : null}
      </form>

      {loading ? (
        <LoadingState label="Loading webhook status..." />
      ) : (
        <div className="space-y-6">
          <div className="grid gap-4 md:grid-cols-2">
            {endpoints.map((ep) => (
              <div key={ep.id} className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-sm font-semibold text-zinc-100">{ep.name}</div>
                    <div className="truncate font-mono text-[11px] text-zinc-500">{ep.url}</div>
                  </div>
                  <div className="flex items-center gap-2">
                    <StatusBadge value={ep.enabled ? "active" : "revoked"} />
                    <button
                      type="button"
                      aria-label={`Delete ${ep.name}`}
                      onClick={() => void deleteEndpoint(ep.id)}
                      className="rounded border border-zinc-800 p-1 text-zinc-500 hover:border-rose-500/40 hover:text-rose-300"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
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
