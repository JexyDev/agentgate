# Data Dictionary — AgentGate (PostgreSQL 16 + SQLite)

Production DDL lives in [001_initial_schema.sql](../migrations/postgres/001_initial_schema.sql), RLS policies and indexes in [002_rls_and_indexes.sql](../migrations/postgres/002_rls_and_indexes.sql), and rollback SQL in [003_rollback.sql](../migrations/postgres/003_rollback.sql).

## Tables

| Table | Purpose | Key Constraints & Isolation |
| --- | --- | --- |
| `tenants` | Workspace root record (slug, plan, RPM ceiling) | `UNIQUE(slug)`, `CHECK(rate_limit_rpm > 0)` |
| `users` | Tenant operator accounts with `scrypt` password hashes | `UNIQUE(tenant_id, email)`, role check, RLS forced |
| `api_keys` | SHA-256 hashed scoped machine credentials | `UNIQUE(key_hash)`, partial index on active keys, RLS forced |
| `mcp_servers` | Connected MCP servers & tool metadata catalog | `UNIQUE(tenant_id, name)`, RLS forced |
| `agents` | Registered AI agents with lifecycle status & counters | `UNIQUE(tenant_id, name)`, status check (`active`/`quarantined`/`retired`), RLS forced |
| `policies` | Prioritized declarative rules (`ALLOW`/`DENY`/`REQUIRE_APPROVAL`/`REDACT`) | `CHECK(priority BETWEEN 1 AND 10000)`, index `(tenant_id, enabled, priority)` |
| `vault_secrets` | AES-256-GCM encrypted upstream secrets + masked preview | `UNIQUE(tenant_id, name)`, `version >= 1`, never stores plaintext |
| `tool_traces` | Intercepted MCP invocations, spans, DLP findings, latency, cost | Indexes on `(tenant_id, created_at DESC)`, `decision`, `risk_score`, `agent_name` |
| `approvals` | HITL queue with expiry TTL, review metadata, execution result | Index `(tenant_id, status, expires_at)` |
| `webhook_endpoints` | HMAC-signed webhook targets with encrypted signing keys | RLS forced |
| `webhook_deliveries` | Delivery history, retry timestamps, DLQ status | Index `(tenant_id, status, next_retry_at)` |
| `audit_logs` | Append-only SHA-256 hash chain per tenant | `UNIQUE(tenant_id, seq)`, index `(tenant_id, seq DESC)` |

## Multi-tenant RLS pattern (PostgreSQL 16)
Every tenant-scoped table enables and forces Row-Level Security (`FORCE ROW LEVEL SECURITY`):
```sql
USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
```
Application transactions call `SET LOCAL app.current_tenant_id = '<uuid>';` before executing queries.

## Rollback and backups
- Run `pg_dump` before any destructive schema migration and test restore in a disposable database.
- `003_rollback.sql` drops tables in reverse dependency order for clean teardown only after verified backups.
