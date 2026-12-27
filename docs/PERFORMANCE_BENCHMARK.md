# Performance Benchmark — AgentGate

All numbers below were measured empirically on this machine on **December 27, 2026** (Node.js `v22.23.4`, in-memory `node:sqlite`, `dryRun=true`).

## Reproducible command
```bash
npm run benchmark -- --iterations 500
```

## Measured results

| Metric | 500 Iterations | 100 Iterations (`verify-all.sh`) |
| --- | ---: | ---: |
| Total time | `201.38 ms` | `51.97 ms` |
| Throughput | `2,483 invocations/sec` | `1,924 invocations/sec` |
| p50 latency | `0.332 ms` | `0.381 ms` |
| p95 latency | `0.577 ms` | `1.318 ms` |
| p99 latency | `2.405 ms` | `4.790 ms` |

## What this measures (and what it does not)
- **Measured:** Stage 1 (tenant/agent lookup) + Stage 2 (rate limiter bypass in dry-run) + Stage 3 (DLP regex/Luhn scan) + Stage 4 (dynamic risk scoring + SQLite policy query + glob evaluation) + Stage 5 (dry-run result assembly).
- **Not measured:** Network round-trip time, disk fsync latency in persistent SQLite WAL mode, PostgreSQL RTT, TLS termination, or remote upstream MCP server execution time.

## Optimization opportunities for high-scale production
- Cache compiled policy lists per tenant with invalidation on `POST`/`PATCH`/`DELETE /api/v1/policies` instead of querying SQLite on every call.
- Precompile policy glob and argument regex patterns at save time.
- Move webhook delivery to a dedicated background queue (BullMQ/Redis) when fan-out grows.
