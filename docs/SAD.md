# Software Architecture Document (SAD) — AgentGate

## 1. High-level architecture

```mermaid
flowchart LR
  Agent["AI Agent / MCP Client"] -->|"POST /mcp (JSON-RPC 2.0) or stdio"| GW["McpGateway (5-Stage Pipeline)"]
  User["Operator / Auditor / Approver"] -->|"HTTPS"| Web["React 19 Control Plane (dist-web/)"]
  Web -->|"REST API v1 + Bearer Session"| API["HTTP Router & RBAC Guard"]
  API --> GW
  API --> Repo["AgentGateRepository"]
  GW --> Limiter["TokenBucketRateLimiter"]
  GW --> DLP["DLP & PII Scanner"]
  GW --> Policy["Declarative Policy Engine"]
  GW --> Upstream["Sandbox Tool Registry"]
  GW --> Repo
  Repo --> SQLite["node:sqlite (WAL + FK, Local/CI)"]
  Repo -.->|"Production Schema"| PG["PostgreSQL 16 + RLS"]
  API --> Vault["AES-256-GCM Secret Vault"]
  API --> Audit["SHA-256 Hash-Chain Audit Log"]
  API --> WH["HMAC Webhook Dispatcher + DLQ"]
  API --> Metrics["Prometheus /metrics & OpenAPI 3.1"]
```

## 2. Five-stage MCP interception pipeline

```mermaid
sequenceDiagram
  participant C as MCP Client
  participant G as McpGateway
  participant L as Rate Limiter
  participant D as DLP Scanner
  participant P as Policy Engine
  participant H as HITL Queue / Upstream

  C->>G: tools/call (server__tool, args)
  G->>G: Stage 1 — Tenant & Agent Quarantine Check
  alt Quarantined
    G-->>C: QUARANTINED (trace + audit)
  else Active
    G->>L: Stage 2 — Consume token bucket
    alt Exceeded RPM
      G-->>C: RATE_LIMITED
    else Allowed
      G->>D: Stage 3 — Scan & redact secrets/PII
      G->>P: Stage 4 — Dynamic risk score + priority rule match
      alt DENY
        G-->>C: DENY (trace + audit + webhook)
      else REQUIRE_APPROVAL
        G->>H: Queue pending HITL approval
        G-->>C: REQUIRE_APPROVAL (approvalId)
      else ALLOW / REDACT
        G->>H: Stage 5 — Execute sandbox tool & redact output
        G-->>C: Structured result + trace span waterfall
      end
    end
  end
```

## 3. Module boundaries

- `src/shared/` — Domain types, 5-role fail-closed RBAC matrix, Zod request/MCP schemas.
- `src/core/` — Pure, deterministic security primitives (`crypto`, `dlp`, `policy-engine`, `rate-limiter`, `audit-chain`, `state-machine`, `webhooks`, `csv`).
- `src/db/` — Database initialization, SQLite DDL matching PostgreSQL 16, repository layer, realistic idempotent seed data.
- `src/mcp/` — 5-stage interception gateway, JSON-RPC 2.0 handler, stdio entrypoint, SEP-1865 MCP App UI resource, sandbox upstream tools.
- `src/api/` — HTTP server utilities, authentication/RBAC middleware, OpenAPI 3.1 spec, Prometheus metrics, REST router + static SPA fallback.
- `web/src/` — React 19 + Tailwind CSS 4 control plane with typed API client, accessible SVG charts, and 9 operational views plus sign-in.

## 4. Key trade-offs

- **Built-in `node:sqlite` vs. mandatory Postgres for local dev:** Using `node:sqlite` keeps local setup and GitHub Actions fast and dependency-free while shipping verified PostgreSQL 16 + RLS DDL in `migrations/postgres/` for production deployments.
- **Zero-dependency SVG charts vs. charting libraries:** Custom SVG charts eliminate bundle bloat and version churn while staying crisp and keyboard/screen-reader friendly (`role="img"`, `aria-label`).
- **Fail-closed defaults:** Unmatched high-risk invocations escalate to `REQUIRE_APPROVAL`; unknown roles return `false` on permission checks; SSRF-protected webhooks block loopback/RFC1918 addresses unless explicitly allowed for local testing.
