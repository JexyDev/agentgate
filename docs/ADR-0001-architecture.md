# ADR-0001: Dual Persistence Strategy & Modular Monolith Architecture

- **Status:** Accepted
- **Date:** December 27, 2026

## Context
AgentGate needs to run out of the box with zero external dependencies for local developer evaluation and fast CI pipelines, while also documenting and supporting a production PostgreSQL 16 schema with strict Row-Level Security (RLS).

## Decision
1. Implement a single modular-monolith Node.js 22 ESM codebase (`src/`) serving REST API v1, MCP JSON-RPC 2.0 (`POST /mcp`), standalone stdio MCP mode (`src/mcp/stdio.ts`), Prometheus `/metrics`, and the built React 19 SPA (`dist-web/`).
2. Use Node.js 22's built-in `node:sqlite` (`WAL` + `PRAGMA foreign_keys = ON`) for zero-setup runtime persistence and CI tests.
3. Ship matching production PostgreSQL 16 DDL with `FORCE ROW LEVEL SECURITY` in `migrations/postgres/` and Docker Compose provisioning.

## Consequences
- **Positive:** Fast `npm ci && npm run verify` (<10s), zero native C++ addon failures across Linux/macOS/Windows, clear migration path to PostgreSQL 16.
- **Trade-off:** `node:sqlite` currently emits an `ExperimentalWarning` on Node 22.23.4; multi-instance horizontal scaling requires adding a live `pg` repository adapter in v1.1.
