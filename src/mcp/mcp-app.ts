// SEP-1865 MCP App UI resource (`text/html;profile=mcp-app`)
// Renders an interactive AgentGate security summary inside MCP hosts.

export const MCP_APP_URI = "ui://agentgate/inspector.html";
export const MCP_APP_MIME = "text/html;profile=mcp-app";

export function buildMcpAppHtml(): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>AgentGate Inspector</title>
  <style>
    :root { color-scheme: dark; --bg: #09090b; --card: #111115; --line: #27272a; --txt: #fafafa; --muted: #a1a1aa; --ok: #10b981; --warn: #f59e0b; --bad: #f43f5e; }
    * { box-sizing: border-box; font-family: ui-sans-serif, system-ui, sans-serif; }
    body { margin: 0; padding: 16px; background: var(--bg); color: var(--txt); }
    .card { background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 14px; margin-bottom: 12px; }
    .row { display: flex; justify-content: space-between; align-items: center; gap: 12px; }
    .badge { padding: 3px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; background: #18181b; border: 1px solid var(--line); }
    .ok { color: var(--ok); } .warn { color: var(--warn); } .bad { color: var(--bad); }
    .muted { color: var(--muted); font-size: 12px; }
    pre { margin: 8px 0 0; padding: 10px; border-radius: 8px; background: #09090b; border: 1px solid var(--line); overflow: auto; font-size: 12px; }
  </style>
</head>
<body>
  <div class="card">
    <div class="row">
      <strong>AgentGate MCP Inspector</strong>
      <span class="badge ok">Policy Pipeline Active</span>
    </div>
    <p class="muted" id="status">Waiting for tool invocation payload...</p>
    <pre id="payload">{}</pre>
  </div>
  <script>
    window.addEventListener("message", (event) => {
      const msg = event.data;
      if (!msg || typeof msg !== "object") return;
      if (msg.method === "ui/notifications/tool-result" && msg.params) {
        document.getElementById("status").textContent = "Received intercepted trace snapshot.";
        document.getElementById("payload").textContent = JSON.stringify(msg.params.structuredContent || msg.params, null, 2);
      }
    });
  </script>
</body>
</html>`;
}
