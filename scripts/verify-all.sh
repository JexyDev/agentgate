#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

echo "[1/6] Typecheck..."
npm run typecheck

echo "[2/6] Lint..."
npm run lint

echo "[3/6] Format check..."
npm run format:check

echo "[4/6] Build API & run test suite..."
npm test

echo "[5/6] Build web control plane..."
npm run build:web

echo "[6/6] Gateway pipeline benchmark smoke..."
node dist/scripts/benchmark.js --iterations 100

echo "ALL CHECKS PASSED"
