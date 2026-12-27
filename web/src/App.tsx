import { useEffect, useState } from "react";
import {
  apiFetch,
  getStoredToken,
  setStoredToken,
  type AuthUser,
  type TenantInfo,
} from "./lib/api.js";
import { Layout, type NavRoute } from "./components/Layout.js";
import { LoadingState } from "./components/Ui.js";
import { LoginPage } from "./pages/LoginPage.js";
import { OverviewPage } from "./pages/OverviewPage.js";
import { TracesPage } from "./pages/TracesPage.js";
import { ApprovalsPage } from "./pages/ApprovalsPage.js";
import { PoliciesPage } from "./pages/PoliciesPage.js";
import { RegistryPage } from "./pages/RegistryPage.js";
import { VaultPage } from "./pages/VaultPage.js";
import { WebhooksPage } from "./pages/WebhooksPage.js";
import { AuditPage } from "./pages/AuditPage.js";
import { TeamPage } from "./pages/TeamPage.js";

export function App() {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [tenant, setTenant] = useState<TenantInfo | null>(null);
  const [checkingSession, setCheckingSession] = useState(true);
  const [route, setRoute] = useState<NavRoute>("overview");
  const [pendingApprovals, setPendingApprovals] = useState(0);

  async function refreshPendingCount() {
    try {
      const res = await apiFetch<{ approvals: Array<{ status: string }> }>(
        "/api/v1/approvals?status=pending",
      );
      setPendingApprovals(res.approvals.length);
    } catch {
      // ignore if current role lacks approvals:read
    }
  }

  useEffect(() => {
    const token = getStoredToken();
    if (!token) {
      setCheckingSession(false);
      return;
    }
    void apiFetch<{
      auth: { actorId: string; email: string; fullName: string; role: AuthUser["role"] };
      tenant: TenantInfo;
    }>("/api/v1/auth/me")
      .then((res) => {
        setUser({
          id: res.auth.actorId,
          email: res.auth.email,
          fullName: res.auth.fullName,
          role: res.auth.role,
          tenantId: res.tenant.id,
        });
        setTenant(res.tenant);
        void refreshPendingCount();
      })
      .catch(() => {
        setStoredToken(null);
      })
      .finally(() => setCheckingSession(false));
  }, []);

  if (checkingSession) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-zinc-950 p-6">
        <div className="w-full max-w-sm">
          <LoadingState label="Restoring session..." />
        </div>
      </div>
    );
  }

  if (!user) {
    return (
      <LoginPage
        onAuthenticated={(u, t) => {
          setUser(u);
          setTenant(t);
          setRoute("overview");
          void refreshPendingCount();
        }}
      />
    );
  }

  function handleLogout() {
    setStoredToken(null);
    setUser(null);
    setTenant(null);
  }

  return (
    <Layout
      route={route}
      onNavigate={setRoute}
      user={user}
      tenant={tenant}
      pendingApprovals={pendingApprovals}
      onLogout={handleLogout}
    >
      {route === "overview" ? (
        <OverviewPage onNavigate={setRoute} onPendingCount={setPendingApprovals} />
      ) : null}
      {route === "traces" ? <TracesPage /> : null}
      {route === "approvals" ? <ApprovalsPage onPendingCount={setPendingApprovals} /> : null}
      {route === "policies" ? (
        <PoliciesPage onPendingRefresh={() => void refreshPendingCount()} />
      ) : null}
      {route === "registry" ? <RegistryPage /> : null}
      {route === "vault" ? <VaultPage /> : null}
      {route === "webhooks" ? <WebhooksPage /> : null}
      {route === "audit" ? <AuditPage /> : null}
      {route === "team" ? <TeamPage /> : null}
    </Layout>
  );
}
