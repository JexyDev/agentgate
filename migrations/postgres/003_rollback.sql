-- AgentGate Rollback Migration (destructive; run only after verified backup)
-- 003_rollback.sql

DROP TABLE IF EXISTS audit_logs;
DROP TABLE IF EXISTS webhook_deliveries;
DROP TABLE IF EXISTS webhook_endpoints;
DROP TABLE IF EXISTS approvals;
DROP TABLE IF EXISTS tool_traces;
DROP TABLE IF EXISTS vault_secrets;
DROP TABLE IF EXISTS policies;
DROP TABLE IF EXISTS agents;
DROP TABLE IF EXISTS mcp_servers;
DROP TABLE IF EXISTS api_keys;
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS tenants;
