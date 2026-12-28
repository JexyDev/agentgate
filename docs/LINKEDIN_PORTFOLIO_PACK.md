# Portfolio & LinkedIn Content Pack — AgentGate

_Status: Updated for v1.4.0 (December 28, 2026). Drafts ready for manual review; no automated post is sent without user approval._

## 1. Evidence brief (verified from this repo)

- **Repository:** `https://github.com/JexyDev/agentgate` (MIT, public)
- **Current release:** `v1.4.0`
- **Stack:** Node.js 22 (strict TypeScript 5.8), built-in `node:sqlite` + PostgreSQL 16 `FORCE RLS` migrations (incl. `004_idempotency_keys.sql`) & transaction helper, React 19, Vite 6, Tailwind CSS 4, Zod 4.6, Docker (non-root), GitHub Actions CI.
- **Verified checks:** `26/26` tests passing across `11` suites (`node:test`), `0` errors across typecheck/lint/format/build (`vite build` in `2.89s`).
- **Verified benchmark (v1.4.0, in-memory dry-run, `n=500`):** `2,242 invocations/sec`, `p50 0.367 ms`, `p95 0.607 ms`, `p99 2.627 ms` (`n=100` smoke: `2,777 inv/sec`, `p50 0.241 ms`).
- **Key limitations stated honestly:** Learning project, not a production-hardened SaaS. Local zero-setup persistence still uses `node:sqlite`; wiring the live PostgreSQL repository adapter into runtime endpoints remains planned work.

## 2. LinkedIn Projects section summary (English)

**AgentGate v1.4.0 — Open-Source MCP Security Gateway & Observability Control Plane**
Built a multi-tenant learning prototype for Model Context Protocol (MCP) tool invocations in TypeScript, Node.js 22, and React 19. Implemented a 5-stage interception pipeline (tenant/pause/quarantine check, token-bucket rate limiting, DLP secret/PII redaction incl. Indonesian NIK & Shannon-entropy token detection, cached priority policy engine with pre-compiled globs, and HITL approval queue), AES-256-GCM secret vault, persistent `Idempotency-Key` support, SHA-256 audit hash chain, remote HTTP proxy with IPv4/IPv6 SSRF protection and Registry Proxy Test UI, modular SRP repo/route architecture, PostgreSQL 16 `FORCE RLS` migrations, and 26/26 passing automated tests (`node:test`).

## 3. Suggested follow-up post angle (v1.1.1 bug-hunt & v1.4.0 hardening)

See `~/LinkedIn-Studio/posts-ready/post-6-agentgate-bug-hunt-en.md` for a polished formal English draft highlighting the real bugs caught in self-review (IPv6 SSRF bypasses, `LIMIT NaN` SQLite crash, policy prototype traversal, last-owner lockout, and NIK false positives).
