## Summary

<!-- Describe what this PR changes and why. -->

## Type of Change

- [ ] Feature (`feat`)
- [ ] Bug fix (`fix`)
- [ ] Documentation (`docs`)
- [ ] Refactor / chore (`chore`)
- [ ] Security / CI (`security` / `ci`)

## Verification

- [ ] `npm run typecheck` passes
- [ ] `npm run lint` passes
- [ ] `npm run format:check` passes
- [ ] `npm test` passes
- [ ] `npm run build` passes

## Security Checklist

- [ ] No secrets, tokens, or `.env` files committed
- [ ] New endpoints enforce tenant isolation and fail-closed RBAC
- [ ] External inputs validated with Zod
- [ ] Sensitive mutations logged to the hash-chain audit log
