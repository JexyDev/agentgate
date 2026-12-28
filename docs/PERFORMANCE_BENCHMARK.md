# Performance Benchmark — AgentGate

All numbers below were measured empirically on this machine (Node.js `v22`, in-memory `node:sqlite`, `dryRun=true`).

## Reproducible command

```bash
npm run benchmark -- --iterations 500
```

## Measured results — v1.4.0 (December 28, 2026)

| Metric      |          500 Iterations | 100 Iterations (`verify-all.sh`) |
| ----------- | ----------------------: | -------------------------------: |
| Total time  |             `223.00 ms` |                       `36.01 ms` |
| Throughput  | `2,242 invocations/sec` |          `2,777 invocations/sec` |
| p50 latency |              `0.367 ms` |                       `0.241 ms` |
| p95 latency |              `0.607 ms` |                       `0.751 ms` |
| p99 latency |              `2.627 ms` |                       `4.263 ms` |

_Previous baselines: `v1.2.0` (`n=500`, Dec 28): `854 invocations/sec`, `p50 1.006 ms`, `p95 2.466 ms`, `p99 5.402 ms`; `v1.0.0` (`n=500`, Dec 27): `2,483 invocations/sec`, `p50 0.332 ms`, `p95 0.577 ms`, `p99 2.405 ms`. In `v1.4.0`, per-tenant policy caching and pre-compiled glob regexes restored sub-0.4 ms median dry-run latency; single-run variance still reflects host CPU load._

## What this measures (and what it does not)

- **Measured:** Stage 1 (tenant/agent/server status lookup) + Stage 2 (rate limiter bypass in dry-run) + Stage 3 (DLP regex/Luhn/NIK/Shannon-entropy scan) + Stage 4 (dynamic risk scoring + cached policy lookup + pre-compiled glob evaluation) + Stage 5 (dry-run result assembly).
- **Not measured:** Network round-trip time, disk fsync latency in persistent SQLite WAL mode, PostgreSQL RTT, TLS termination, or remote upstream MCP server execution time.

## Optimization opportunities for high-scale production

- Move webhook delivery to a dedicated background queue (BullMQ/Redis) when fan-out grows.
- Wire a live PostgreSQL 16 connection pool (`DATABASE_URL`) directly into repository adapters when deploying multi-instance replicas.
