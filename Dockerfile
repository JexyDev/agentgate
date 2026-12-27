# Multi-stage production Dockerfile for AgentGate
FROM node:22-alpine AS builder
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY tsconfig.json tsconfig.build.json vite.config.ts ./
COPY src ./src
COPY web ./web
COPY tests ./tests
COPY scripts ./scripts

RUN npm run build

FROM node:22-alpine AS runtime
WORKDIR /app

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=3400
ENV AGENTGATE_DB_PATH=/data/agentgate.db
ENV AGENTGATE_SEED_DEMO=false

RUN addgroup -S agentgate && adduser -S -G agentgate agentgate \
  && mkdir -p /data && chown -R agentgate:agentgate /data /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

COPY --from=builder --chown=agentgate:agentgate /app/dist/src ./dist/src
COPY --from=builder --chown=agentgate:agentgate /app/dist-web ./dist-web
COPY --from=builder --chown=agentgate:agentgate /app/migrations ./migrations

USER agentgate
EXPOSE 3400

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:3400/health >/dev/null 2>&1 || exit 1

CMD ["node", "dist/src/server.js"]
