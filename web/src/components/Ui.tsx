import type { ReactNode } from "react";
import { AlertCircle, Loader2, X } from "lucide-react";

const DECISION_STYLES: Record<string, string> = {
  ALLOW: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  REDACT: "bg-sky-500/15 text-sky-300 border-sky-500/30",
  REQUIRE_APPROVAL: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  DENY: "bg-rose-500/15 text-rose-300 border-rose-500/30",
  RATE_LIMITED: "bg-orange-500/15 text-orange-300 border-orange-500/30",
  QUARANTINED: "bg-rose-600/20 text-rose-200 border-rose-500/40",
  pending: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  approved: "bg-sky-500/15 text-sky-300 border-sky-500/30",
  executed: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  rejected: "bg-rose-500/15 text-rose-300 border-rose-500/30",
  expired: "bg-zinc-700/40 text-zinc-300 border-zinc-600/40",
  active: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  quarantined: "bg-rose-500/15 text-rose-300 border-rose-500/30",
  revoked: "bg-zinc-700/40 text-zinc-400 border-zinc-600/40",
  delivered: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  retrying: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  dlq: "bg-rose-500/15 text-rose-300 border-rose-500/30",
};

export function StatusBadge({ value }: { value: string }) {
  const cls = DECISION_STYLES[value] ?? "bg-zinc-800 text-zinc-300 border-zinc-700";
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-medium tracking-tight ${cls}`}
    >
      {value.replaceAll("_", " ")}
    </span>
  );
}

export function RiskPill({ score }: { score: number }) {
  const color =
    score >= 80
      ? "text-rose-300 bg-rose-500/15 border-rose-500/30"
      : score >= 60
        ? "text-orange-300 bg-orange-500/15 border-orange-500/30"
        : score >= 30
          ? "text-amber-300 bg-amber-500/15 border-amber-500/30"
          : "text-emerald-300 bg-emerald-500/15 border-emerald-500/30";
  return (
    <span
      className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-xs ${color}`}
    >
      {score}
    </span>
  );
}

export function KpiCard({
  label,
  value,
  hint,
  icon,
  tone = "neutral",
}: {
  label: string;
  value: string | number;
  hint?: string;
  icon: ReactNode;
  tone?: "neutral" | "good" | "warn" | "bad";
}) {
  const accent =
    tone === "good"
      ? "text-emerald-400"
      : tone === "warn"
        ? "text-amber-400"
        : tone === "bad"
          ? "text-rose-400"
          : "text-zinc-300";
  return (
    <div className="rounded-xl border border-zinc-800/90 bg-zinc-900/70 p-4 transition-colors hover:border-zinc-700">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium text-zinc-400">{label}</span>
        <span className={accent}>{icon}</span>
      </div>
      <div className="mt-2 font-mono text-2xl font-semibold tracking-tight text-zinc-50">
        {value}
      </div>
      {hint ? <div className="mt-1 text-xs text-zinc-500">{hint}</div> : null}
    </div>
  );
}

export function LoadingState({ label = "Loading data..." }: { label?: string }) {
  return (
    <div className="flex items-center justify-center gap-2.5 rounded-xl border border-zinc-800 bg-zinc-900/50 py-14 text-sm text-zinc-400">
      <Loader2 className="h-4 w-4 animate-spin text-emerald-400" />
      <span>{label}</span>
    </div>
  );
}

export function ErrorBanner({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200"
    >
      <div className="flex items-center gap-2">
        <AlertCircle className="h-4 w-4 shrink-0 text-rose-400" />
        <span>{message}</span>
      </div>
      {onRetry ? (
        <button
          type="button"
          onClick={onRetry}
          className="rounded-lg border border-rose-400/40 bg-rose-500/20 px-3 py-1 text-xs font-medium text-rose-100 hover:bg-rose-500/30"
        >
          Retry
        </button>
      ) : null}
    </div>
  );
}

export function EmptyState({ title, description }: { title: string; description: string }) {
  return (
    <div className="rounded-xl border border-dashed border-zinc-800 bg-zinc-900/30 px-6 py-12 text-center">
      <p className="text-sm font-medium text-zinc-200">{title}</p>
      <p className="mt-1 text-xs text-zinc-500">{description}</p>
    </div>
  );
}

export function Drawer({
  open,
  title,
  onClose,
  children,
}: {
  open: boolean;
  title: string;
  onClose: () => void;
  children: ReactNode;
}) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-xs">
      <button
        type="button"
        aria-label="Close drawer overlay"
        className="flex-1 cursor-default"
        onClick={onClose}
      />
      <aside
        role="dialog"
        aria-modal="true"
        aria-label={title}
        className="flex h-full w-full max-w-xl flex-col border-l border-zinc-800 bg-zinc-950 shadow-2xl"
      >
        <div className="flex items-center justify-between border-b border-zinc-800 px-5 py-4">
          <h2 className="text-sm font-semibold text-zinc-100">{title}</h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            className="rounded-lg p-1.5 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto p-5">{children}</div>
      </aside>
    </div>
  );
}

export function PageHeader({
  title,
  description,
  actions,
}: {
  title: string;
  description: string;
  actions?: ReactNode;
}) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-zinc-50">{title}</h1>
        <p className="mt-1 text-sm text-zinc-400">{description}</p>
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}
