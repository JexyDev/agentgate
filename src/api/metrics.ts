import type { AgentGateRepository } from "../db/repository.js";

export function renderPrometheusMetrics(repo: AgentGateRepository): string {
  const tenants = repo.listTenants();
  const lines: string[] = [
    "# HELP agentgate_tool_calls_total Total intercepted MCP tool calls per tenant and decision.",
    "# TYPE agentgate_tool_calls_total counter",
    "# HELP agentgate_pending_approvals Current pending HITL approvals per tenant.",
    "# TYPE agentgate_pending_approvals gauge",
    "# HELP agentgate_dlp_redactions_total Total DLP redactions detected per tenant.",
    "# TYPE agentgate_dlp_redactions_total counter",
    "# HELP agentgate_latency_p95_ms Observed p95 gateway latency in milliseconds.",
    "# TYPE agentgate_latency_p95_ms gauge",
  ];

  for (const tenant of tenants) {
    const overview = repo.getOverview(tenant.id);
    const label = `tenant="${tenant.slug}"`;
    for (const [decision, count] of Object.entries(overview.decisionCounts)) {
      lines.push(`agentgate_tool_calls_total{${label},decision="${decision}"} ${count}`);
    }
    lines.push(`agentgate_pending_approvals{${label}} ${overview.kpis.pendingApprovals}`);
    lines.push(`agentgate_dlp_redactions_total{${label}} ${overview.kpis.dlpRedactions}`);
    lines.push(`agentgate_latency_p95_ms{${label}} ${overview.kpis.p95LatencyMs}`);
  }

  return `${lines.join("\n")}\n`;
}
