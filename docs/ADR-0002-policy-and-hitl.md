# ADR-0002: Fail-Closed Policy Engine & Mandatory HITL State Machine

- **Status:** Accepted
- **Date:** December 27, 2026

## Context
Autonomous MCP agents can invoke irreversible tools (DDL, shell execution, refunds, secret overwrites). Silent allow defaults or non-idempotent approval endpoints create unacceptable operational risk.

## Decision
1. Evaluate enabled policies in ascending priority order (`DENY`, `REQUIRE_APPROVAL`, `REDACT`, `ALLOW`), combining pipe-delimited glob matching with dynamic risk scoring.
2. Default unmatched calls with dynamic risk score `>= 75` to `REQUIRE_APPROVAL`.
3. Enforce a strict approval state machine (`pending -> approved -> executed`, `pending -> rejected`, `pending -> expired`) with mandatory reviewer justification (`>= 4` chars) and `409 Conflict` on invalid or repeated transitions.
4. Keep RBAC strictly fail-closed: unknown roles evaluate to `false` on every permission check.

## Consequences
- **Positive:** Prevents silent execution of destructive or unreviewed high-risk mutations and eliminates double-execution races.
- **Trade-off:** Slightly higher operational friction for high-risk mutations until teams fine-tune explicit allow policies.
