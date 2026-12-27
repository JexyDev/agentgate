import { useEffect, useState } from "react";
import { Download, ShieldCheck, ShieldAlert } from "lucide-react";
import { apiFetch, downloadAuditExport } from "../lib/api.js";
import { formatRelativeTime, formatShortHash } from "../lib/format.js";
import { ErrorBanner, LoadingState, PageHeader } from "../components/Ui.js";

interface AuditEntry {
  id: string;
  seq: number;
  actorEmail: string;
  actorRole: string;
  action: string;
  resourceType: string;
  summary: string;
  prevHash: string;
  entryHash: string;
  createdAt: string;
}

interface Verification {
  valid: boolean;
  totalEntries: number;
  brokenAtSeq: number | null;
  reason: string | null;
  latestHash: string;
}

export function AuditPage() {
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [verification, setVerification] = useState<Verification | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ entries: AuditEntry[]; verification: Verification }>(
        "/api/v1/audit",
      );
      setEntries(res.entries);
      setVerification(res.verification);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load audit log.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function verifyNow() {
    setError(null);
    try {
      const res = await apiFetch<Verification>("/api/v1/audit/verify");
      setVerification(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Integrity verification failed.");
    }
  }

  async function exportFile(format: "csv" | "json") {
    setError(null);
    try {
      await downloadAuditExport(format);
    } catch (err) {
      setError(err instanceof Error ? err.message : `${format.toUpperCase()} export failed.`);
    }
  }

  return (
    <div>
      <PageHeader
        title="Immutable Audit Hash Chain"
        description="Tamper-evident SHA-256 chain linking every security-relevant mutation. Formula-safe CSV export included."
        actions={
          <>
            <button
              type="button"
              onClick={() => void verifyNow()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/25"
            >
              <ShieldCheck className="h-3.5 w-3.5" /> Verify Chain
            </button>
            <button
              type="button"
              onClick={() => void exportFile("csv")}
              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
            >
              <Download className="h-3.5 w-3.5" /> Export CSV
            </button>
            <button
              type="button"
              onClick={() => void exportFile("json")}
              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
            >
              <Download className="h-3.5 w-3.5" /> Export JSON
            </button>
          </>
        }
      />

      {error ? (
        <div className="mb-4">
          <ErrorBanner message={error} onRetry={load} />
        </div>
      ) : null}

      {verification ? (
        <div
          className={`mb-5 flex flex-wrap items-center justify-between gap-3 rounded-xl border p-4 text-xs ${
            verification.valid
              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-200"
              : "border-rose-500/40 bg-rose-500/10 text-rose-200"
          }`}
        >
          <div className="flex items-center gap-2 font-medium">
            {verification.valid ? (
              <ShieldCheck className="h-4 w-4 text-emerald-400" />
            ) : (
              <ShieldAlert className="h-4 w-4 text-rose-400" />
            )}
            <span>
              {verification.valid
                ? `Hash chain intact across ${verification.totalEntries} entries.`
                : `Integrity violation at seq #${verification.brokenAtSeq}: ${verification.reason}`}
            </span>
          </div>
          <span className="font-mono text-[11px] opacity-80">
            tip={formatShortHash(verification.latestHash)}
          </span>
        </div>
      ) : null}

      {loading ? (
        <LoadingState label="Loading audit chain..." />
      ) : (
        <div className="overflow-x-auto rounded-xl border border-zinc-800 bg-zinc-900/50">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-zinc-800 bg-zinc-900 text-zinc-400">
              <tr>
                <th className="px-4 py-3 font-medium">Seq</th>
                <th className="px-4 py-3 font-medium">Action</th>
                <th className="px-4 py-3 font-medium">Actor</th>
                <th className="px-4 py-3 font-medium">Summary</th>
                <th className="px-4 py-3 font-medium">Hash</th>
                <th className="px-4 py-3 text-right font-medium">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/70">
              {entries.map((e) => (
                <tr key={e.id}>
                  <td className="px-4 py-3 font-mono text-zinc-400">#{e.seq}</td>
                  <td className="px-4 py-3 font-mono text-emerald-400">{e.action}</td>
                  <td className="px-4 py-3">
                    <div className="font-mono text-zinc-200">{e.actorEmail}</div>
                    <div className="text-[10px] text-zinc-500">{e.actorRole}</div>
                  </td>
                  <td className="px-4 py-3 text-zinc-300">{e.summary}</td>
                  <td className="px-4 py-3 font-mono text-[11px] text-zinc-500" title={e.entryHash}>
                    {formatShortHash(e.entryHash)}
                  </td>
                  <td className="px-4 py-3 text-right text-zinc-500">
                    {formatRelativeTime(e.createdAt)}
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
