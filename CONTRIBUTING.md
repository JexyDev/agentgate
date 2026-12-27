# Contributing to AgentGate

Thank you for contributing to AgentGate.

## Workflow

1. Fork or branch from `main` using a descriptive prefix (`feat/`, `fix/`, `docs/`, `chore/`).
2. Keep changes focused and accompanied by automated tests.
3. Run the full quality gate locally before opening a pull request:
   ```bash
   npm run verify
   ```
4. Open a pull request using the repository template. All required CI checks must pass before merging.

## Code Standards

- Strict TypeScript (`no explicit any`).
- Validate external inputs with Zod schemas.
- Enforce tenant scoping and RBAC checks on every new endpoint.
- Follow existing formatting (Prettier) and ESLint rules.
- Never commit secrets, `.env` files, or local database dumps.
