import { useEffect, useState, type FormEvent } from "react";
import { KeyRound, RefreshCw, Ban } from "lucide-react";
import { apiFetch } from "../lib/api.js";
import { formatRelativeTime } from "../lib/format.js";
import { ErrorBanner, LoadingState, PageHeader, StatusBadge } from "../components/Ui.js";

interface SecretItem {
  id: string;
  name: string;
  maskedPreview: string;
  version: number;
  status: string;
  lastRotatedAt: string;
  createdBy: string;
}

export function VaultPage() {
  const [secrets, setSecrets] = useState<SecretItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [value, setValue] = useState("");
  const [rotateTarget, setRotateTarget] = useState<string | null>(null);
  const [rotateVal, setRotateVal] = useState("");

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ secrets: SecretItem[] }>("/api/v1/vault");
      setSecrets(res.secrets);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load vault.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function createSecret(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await apiFetch("/api/v1/vault", {
        method: "POST",
        body: { name: name.toUpperCase(), value },
      });
      setName("");
      setValue("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to store secret.");
    }
  }

  async function rotate(id: string) {
    setError(null);
    try {
      await apiFetch(`/api/v1/vault/${id}/rotate`, {
        method: "POST",
        body: { value: rotateVal },
      });
      setRotateTarget(null);
      setRotateVal("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to rotate secret.");
    }
  }

  async function revoke(id: string) {
    setError(null);
    try {
      await apiFetch(`/api/v1/vault/${id}/revoke`, { method: "POST" });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to revoke secret.");
    }
  }

  return (
    <div>
      <PageHeader
        title="Encrypted Secret Vault (AES-256-GCM)"
        description="Upstream MCP credentials encrypted at rest with authenticated encryption. Plaintext values are never exposed by the API."
      />

      {error ? (
        <div className="mb-4">
          <ErrorBanner message={error} onRetry={load} />
        </div>
      ) : null}

      <form
        onSubmit={createSecret}
        className="mb-6 grid gap-3 rounded-xl border border-zinc-800 bg-zinc-900/50 p-4 sm:grid-cols-3"
      >
        <input
          type="text"
          required
          placeholder="UPPER_SNAKE_NAME"
          value={name}
          onChange={(e) => setName(e.target.value)}
          className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
        />
        <input
          type="password"
          required
          placeholder="Secret value (encrypted immediately)"
          value={value}
          onChange={(e) => setValue(e.target.value)}
          className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
        />
        <button
          type="submit"
          className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
        >
          <KeyRound className="h-3.5 w-3.5" /> Encrypt &amp; Store
        </button>
      </form>

      {loading ? (
        <LoadingState label="Loading vault metadata..." />
      ) : (
        <div className="overflow-x-auto rounded-xl border border-zinc-800 bg-zinc-900/50">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-zinc-800 bg-zinc-900 text-zinc-400">
              <tr>
                <th className="px-4 py-3 font-medium">Name</th>
                <th className="px-4 py-3 font-medium">Masked Preview</th>
                <th className="px-4 py-3 font-medium">Version</th>
                <th className="px-4 py-3 font-medium">Status</th>
                <th className="px-4 py-3 font-medium">Rotated</th>
                <th className="px-4 py-3 text-right font-medium">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/70">
              {secrets.map((s) => (
                <tr key={s.id}>
                  <td className="px-4 py-3 font-mono font-medium text-zinc-100">{s.name}</td>
                  <td className="px-4 py-3 font-mono text-zinc-400">{s.maskedPreview}</td>
                  <td className="px-4 py-3 font-mono text-zinc-300">v{s.version}</td>
                  <td className="px-4 py-3">
                    <StatusBadge value={s.status} />
                  </td>
                  <td className="px-4 py-3 text-zinc-500">{formatRelativeTime(s.lastRotatedAt)}</td>
                  <td className="px-4 py-3 text-right">
                    {rotateTarget === s.id ? (
                      <div className="inline-flex items-center gap-1.5">
                        <input
                          type="password"
                          placeholder="New secret"
                          value={rotateVal}
                          onChange={(e) => setRotateVal(e.target.value)}
                          className="w-36 rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-xs"
                        />
                        <button
                          type="button"
                          onClick={() => void rotate(s.id)}
                          className="rounded bg-emerald-600 px-2 py-1 text-xs text-white"
                        >
                          Save
                        </button>
                      </div>
                    ) : (
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => setRotateTarget(s.id)}
                          className="inline-flex items-center gap-1 rounded border border-zinc-700 px-2 py-1 text-[11px] text-zinc-200 hover:bg-zinc-800"
                        >
                          <RefreshCw className="h-3 w-3" /> Rotate
                        </button>
                        {s.status === "active" ? (
                          <button
                            type="button"
                            onClick={() => void revoke(s.id)}
                            className="inline-flex items-center gap-1 rounded border border-rose-500/30 px-2 py-1 text-[11px] text-rose-300 hover:bg-rose-500/15"
                          >
                            <Ban className="h-3 w-3" /> Revoke
                          </button>
                        ) : null}
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
