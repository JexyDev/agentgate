export function formatRelativeTime(iso: string | null): string {
  if (!iso) return "never";
  const diffSec = Math.round((Date.now() - Date.parse(iso)) / 1000);
  if (Math.abs(diffSec) < 60) return `${Math.max(0, diffSec)}s ago`;
  const diffMin = Math.round(diffSec / 60);
  if (Math.abs(diffMin) < 60) return diffMin > 0 ? `${diffMin}m ago` : `in ${Math.abs(diffMin)}m`;
  const diffHr = Math.round(diffMin / 60);
  if (Math.abs(diffHr) < 24) return diffHr > 0 ? `${diffHr}h ago` : `in ${Math.abs(diffHr)}h`;
  const diffDay = Math.round(diffHr / 24);
  return diffDay > 0 ? `${diffDay}d ago` : `in ${Math.abs(diffDay)}d`;
}

export function formatShortHash(hash: string): string {
  if (hash.length <= 16) return hash;
  return `${hash.slice(0, 8)}…${hash.slice(-6)}`;
}

export function formatUsd(amount: number): string {
  return `$${amount.toFixed(amount < 1 ? 4 : 2)}`;
}
