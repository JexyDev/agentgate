export function executeSandboxTool(
  serverName: string,
  toolName: string,
  args: Record<string, unknown>,
): Record<string, unknown> {
  const executedAt = new Date().toISOString();

  if (serverName === "postgres-prod-mcp" && toolName === "sql_query_readonly") {
    return {
      mode: "sandbox",
      executedAt,
      query: args.query ?? "SELECT 1",
      rowCount: 3,
      rows: [
        { region: "ap-southeast-3", active_tenants: 42 },
        { region: "us-east-1", active_tenants: 68 },
        { region: "eu-central-1", active_tenants: 29 },
      ],
    };
  }

  if (serverName === "stripe-billing-mcp" && toolName === "invoice_list") {
    return {
      mode: "sandbox",
      executedAt,
      statusFilter: args.status ?? "all",
      invoices: [
        { id: "inv_1001", customer: "PT Maju Bersama", amountUsd: 1200, status: "open" },
        { id: "inv_1002", customer: "Karya Digital", amountUsd: 450, status: "paid" },
      ],
    };
  }

  if (serverName === "stripe-billing-mcp" && toolName === "refund_payment") {
    return {
      mode: "sandbox",
      executedAt,
      refundId: "re_sandbox_7742",
      chargeId: args.chargeId ?? "unknown",
      amountUsd: args.amountUsd ?? 0,
      status: "succeeded",
    };
  }

  if (serverName === "github-ops-mcp" && toolName === "pr_list") {
    return {
      mode: "sandbox",
      executedAt,
      repo: args.repo ?? "JexyDev/agentgate",
      pullRequests: [
        { number: 12, title: "feat: add DLP entropy check", checks: "passing" },
        { number: 13, title: "docs: update threat model", checks: "passing" },
      ],
    };
  }

  return {
    mode: "sandbox",
    executedAt,
    server: serverName,
    tool: toolName,
    acknowledgedArgs: args,
    status: "ok",
  };
}
