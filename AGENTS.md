# AGENTS.md — Repository Engineering Rules

## Tech Stack
- Backend & Gateway: Node.js 22+ ESM, TypeScript 5.8 strict mode, `node:http`, `node:sqlite`, `node:crypto`, Zod 3.25
- Web Control Plane: React 19, TypeScript 5.8, Vite 6, Tailwind CSS 4, `lucide-react`
- Production Schema: PostgreSQL 16 with Row-Level Security (`migrations/postgres/`)

## Required Commands
- `npm run typecheck` — TypeScript check across `src/`, `web/src/`, `tests/`, `scripts/`
- `npm run lint` — ESLint flat config (`no-explicit-any: error`)
- `npm run format:check` — Prettier formatting check
- `npm test` — Builds API & runs full `node:test` suite
- `npm run build` — Builds backend (`dist/`) and web control plane (`dist-web/`)
- `npm run verify` — Single-command quality gate

## Engineering Conventions
- Validate every external HTTP/MCP payload with Zod before business logic.
- Enforce tenant isolation (`tenantId` scoped queries) and fail-closed RBAC on every route.
- Never swallow errors silently; map known errors to structured JSON error envelopes with HTTP status codes.
- Keep modules focused on a single responsibility.
- Record all sensitive mutations in the SHA-256 hash-chain audit log.
- Never log or return plaintext secrets, session secrets, passwords, or vault ciphertexts.
- Use feature branches and pull requests merged only after CI passes.
