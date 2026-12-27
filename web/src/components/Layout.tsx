import { useState, type ReactNode } from "react";
import {
  Activity,
  Bot,
  FileCheck2,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Users,
  Webhook,
  X,
} from "lucide-react";
import type { AuthUser, TenantInfo } from "../lib/api.js";

export type NavRoute =
  | "overview"
  | "traces"
  | "approvals"
  | "policies"
  | "registry"
  | "vault"
  | "webhooks"
  | "audit"
  | "team";

const NAV_ITEMS: Array<{ id: NavRoute; label: string; icon: typeof LayoutDashboard }> = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "traces", label: "Live Traces", icon: Activity },
  { id: "approvals", label: "HITL Approvals", icon: ShieldAlert },
  { id: "policies", label: "Policies & Sim", icon: ShieldCheck },
  { id: "registry", label: "Servers & Agents", icon: Bot },
  { id: "vault", label: "Secret Vault", icon: KeyRound },
  { id: "webhooks", label: "Webhooks & DLQ", icon: Webhook },
  { id: "audit", label: "Audit Chain", icon: FileCheck2 },
  { id: "team", label: "Team & RBAC", icon: Users },
];

export function Layout({
  route,
  onNavigate,
  user,
  tenant,
  pendingApprovals,
  onLogout,
  children,
}: {
  route: NavRoute;
  onNavigate: (next: NavRoute) => void;
  user: AuthUser;
  tenant: TenantInfo | null;
  pendingApprovals: number;
  onLogout: () => void;
  children: ReactNode;
}) {
  const [mobileOpen, setMobileOpen] = useState(false);

  const navContent = (
    <div className="flex h-full flex-col">
      <div className="flex items-center gap-2.5 border-b border-zinc-800 px-5 py-4">
        <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-emerald-500/40 bg-emerald-500/15 text-emerald-400">
          <Shield className="h-4 w-4" />
        </div>
        <div>
          <div className="text-sm font-semibold tracking-tight text-zinc-50">AgentGate</div>
          <div className="font-mono text-[10px] text-zinc-500">MCP Security Plane</div>
        </div>
      </div>

      <nav className="flex-1 space-y-1 overflow-y-auto px-3 py-4" aria-label="Primary navigation">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = route === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                onNavigate(item.id);
                setMobileOpen(false);
              }}
              className={`flex w-full items-center justify-between rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
                active
                  ? "bg-emerald-500/15 text-emerald-300"
                  : "text-zinc-400 hover:bg-zinc-800/70 hover:text-zinc-100"
              }`}
            >
              <span className="flex items-center gap-2.5">
                <Icon className="h-4 w-4" />
                <span>{item.label}</span>
              </span>
              {item.id === "approvals" && pendingApprovals > 0 ? (
                <span className="rounded-full bg-amber-500/20 px-2 py-0.5 font-mono text-[11px] font-semibold text-amber-300">
                  {pendingApprovals}
                </span>
              ) : null}
            </button>
          );
        })}
      </nav>

      <div className="border-t border-zinc-800 p-4">
        <div className="rounded-lg border border-zinc-800 bg-zinc-900/70 p-3">
          <div className="truncate text-xs font-medium text-zinc-200">{user.fullName}</div>
          <div className="truncate font-mono text-[11px] text-zinc-500">{user.email}</div>
          <div className="mt-2 flex items-center justify-between gap-2">
            <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] uppercase text-emerald-300">
              {user.role.replaceAll("_", " ")}
            </span>
            <button
              type="button"
              onClick={onLogout}
              className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-xs text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"
            >
              <LogOut className="h-3.5 w-3.5" />
              Exit
            </button>
          </div>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-100 lg:flex">
      <aside className="hidden w-64 shrink-0 border-r border-zinc-800 bg-zinc-950 lg:block">
        <div className="sticky top-0 h-screen">{navContent}</div>
      </aside>

      {mobileOpen ? (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div className="w-64 border-r border-zinc-800 bg-zinc-950">{navContent}</div>
          <button
            type="button"
            aria-label="Close navigation"
            className="flex-1 bg-black/70"
            onClick={() => setMobileOpen(false)}
          />
        </div>
      ) : null}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex items-center justify-between border-b border-zinc-800/90 bg-zinc-950/90 px-4 py-3 backdrop-blur-md lg:px-8">
          <div className="flex items-center gap-3">
            <button
              type="button"
              aria-label="Toggle menu"
              onClick={() => setMobileOpen((v) => !v)}
              className="rounded-lg border border-zinc-800 p-1.5 text-zinc-300 lg:hidden"
            >
              {mobileOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
            </button>
            <div className="text-xs text-zinc-400">
              Tenant:{" "}
              <span className="font-medium text-zinc-100">
                {tenant?.name ?? "Unknown Workspace"}
              </span>
              {tenant ? (
                <span className="ml-2 hidden rounded border border-zinc-700 bg-zinc-900 px-1.5 py-0.5 font-mono text-[10px] uppercase text-zinc-400 sm:inline">
                  {tenant.plan}
                </span>
              ) : null}
            </div>
          </div>
          <div className="flex items-center gap-3 text-xs">
            <a
              href="/api/v1/openapi.json"
              target="_blank"
              rel="noreferrer"
              className="hidden rounded-lg border border-zinc-800 px-2.5 py-1 font-mono text-zinc-400 hover:border-zinc-700 hover:text-zinc-200 sm:inline"
            >
              OpenAPI 3.1
            </a>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 font-mono text-[11px] text-emerald-300">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
              Gateway Live
            </span>
          </div>
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 lg:px-8">{children}</main>
      </div>
    </div>
  );
}
