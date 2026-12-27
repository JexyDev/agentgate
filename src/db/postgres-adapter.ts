/**
 * PostgreSQL 16 + Row-Level Security (RLS) transaction helper contract.
 *
 * AgentGate ships full PostgreSQL 16 DDL + FORCE ROW LEVEL SECURITY migrations under
 * `migrations/postgres/`. Any `pg`-compatible pool (node-postgres) can plug into
 * `withTenantTransaction` so every query runs strictly scoped to `app.current_tenant_id`.
 */

export interface SqlQueryResult<T = Record<string, unknown>> {
  rows: T[];
  rowCount: number | null;
}

export interface PgClientLike {
  query<T = Record<string, unknown>>(text: string, values?: unknown[]): Promise<SqlQueryResult<T>>;
  release(err?: Error | boolean): void;
}

export interface PgPoolLike {
  connect(): Promise<PgClientLike>;
}

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function assertValidTenantUuid(tenantId: string): string {
  if (!UUID_REGEX.test(tenantId)) {
    throw new Error(`Invalid tenant UUID for RLS context: ${tenantId}`);
  }
  return tenantId.toLowerCase();
}

/**
 * Executes `fn` inside a PostgreSQL transaction with `SET LOCAL app.current_tenant_id`
 * so PostgreSQL `FORCE ROW LEVEL SECURITY` policies isolate tenant rows at the database layer.
 */
export async function withTenantTransaction<T>(
  pool: PgPoolLike,
  tenantId: string,
  fn: (client: PgClientLike) => Promise<T>,
): Promise<T> {
  const safeTenantId = assertValidTenantUuid(tenantId);
  const client = await pool.connect();
  let failed = false;

  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [safeTenantId]);
    const result = await fn(client);
    await client.query("COMMIT");
    return result;
  } catch (err) {
    failed = true;
    try {
      await client.query("ROLLBACK");
    } catch {
      // preserve original error
    }
    throw err;
  } finally {
    client.release(failed);
  }
}
