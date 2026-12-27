import crypto from "node:crypto";
import { scanAndRedact } from "../core/dlp.js";
import { computeDynamicRiskScore, evaluatePolicies } from "../core/policy-engine.js";
import { TokenBucketRateLimiter } from "../core/rate-limiter.js";
import type { AgentGateRepository } from "../db/repository.js";
import { MCP_APP_MIME, MCP_APP_URI, buildMcpAppHtml } from "./mcp-app.js";
import { APP_VERSION } from "../shared/version.js";
import { executeSandboxTool } from "./upstream-registry.js";
import type {
  ApprovalRecord,
  PipelineSpan,
  Role,
  ToolTraceRecord,
  TraceDecision,
} from "../shared/types.js";

export interface GatewayInvokeInput {
  tenantId: string;
  agentName: string;
  serverName: string;
  toolName: string;
  arguments: Record<string, unknown>;
  actorEmail: string;
  actorRole: Role;
  dryRun?: boolean;
}

export interface GatewayInvokeOutput {
  trace: ToolTraceRecord;
  approval: ApprovalRecord | null;
  decision: TraceDecision;
  result: Record<string, unknown> | null;
}

export class McpGateway {
  constructor(
    private readonly repo: AgentGateRepository,
    private readonly rateLimiter: TokenBucketRateLimiter,
  ) {}

  invoke(input: GatewayInvokeInput): GatewayInvokeOutput {
    const startMs = performance.now();
    const traceId = `tr_${crypto.randomBytes(6).toString("hex")}`;
    const spanId = `sp_${crypto.randomBytes(4).toString("hex")}`;
    const spans: PipelineSpan[] = [];

    // Stage 1: Identity, tenant & agent status check
    const s1 = performance.now();
    const agent = this.repo.getAgentByName(input.tenantId, input.agentName);
    const server = this.repo.getServerByName(input.tenantId, input.serverName);
    const toolDef = server?.tools.find((t) => t.name === input.toolName);
    const effectiveRole: Role = agent?.roleScope ?? input.actorRole;

    if (agent && (agent.status === "quarantined" || agent.status === "retired")) {
      const isRetired = agent.status === "retired";
      spans.push({
        stage: "identity_and_tenant",
        status: "blocked",
        durationMs: roundMs(performance.now() - s1),
        detail: `agent=${input.agentName} ${agent.status}`,
      });
      return this.finalize({
        input,
        traceId,
        spanId,
        agentId: agent.id,
        serverId: server?.id ?? null,
        decision: isRetired ? "DENY" : "QUARANTINED",
        riskScore: isRetired ? 80 : 95,
        matchedPolicyId: null,
        matchedPolicyName: null,
        reason: isRetired
          ? `Agent "${input.agentName}" is retired and barred from invoking MCP tools.`
          : `Agent "${input.agentName}" is quarantined and blocked from invoking MCP tools.`,
        dlpFindings: [],
        redactedArgs: scanAndRedact(input.arguments).redacted,
        redactedResult: null,
        spans,
        totalMs: roundMs(performance.now() - startMs),
        estimatedCostUsd: 0,
        approval: null,
      });
    }

    if (server && server.status === "paused") {
      spans.push({
        stage: "identity_and_tenant",
        status: "blocked",
        durationMs: roundMs(performance.now() - s1),
        detail: `server=${input.serverName} paused`,
      });
      return this.finalize({
        input,
        traceId,
        spanId,
        agentId: agent?.id ?? null,
        serverId: server.id,
        decision: "DENY",
        riskScore: 40,
        matchedPolicyId: null,
        matchedPolicyName: null,
        reason: `MCP server "${input.serverName}" is paused by administrator.`,
        dlpFindings: [],
        redactedArgs: scanAndRedact(input.arguments).redacted,
        redactedResult: null,
        spans,
        totalMs: roundMs(performance.now() - startMs),
        estimatedCostUsd: 0,
        approval: null,
      });
    }

    spans.push({
      stage: "identity_and_tenant",
      status: "ok",
      durationMs: roundMs(performance.now() - s1),
      detail: `tenant=${input.tenantId.slice(0, 8)} role=${effectiveRole}`,
    });

    // Stage 2: Token-bucket rate limit
    const s2 = performance.now();
    const tenant = this.repo.getTenantById(input.tenantId);
    const limitRpm = agent?.rateLimitRpm ?? tenant?.rateLimitRpm ?? 60;
    const rate = input.dryRun
      ? { allowed: true, remaining: limitRpm, retryAfterSeconds: 0 }
      : this.rateLimiter.check(`${input.tenantId}:${input.agentName}`, limitRpm);

    if (!rate.allowed) {
      spans.push({
        stage: "rate_limiter",
        status: "blocked",
        durationMs: roundMs(performance.now() - s2),
        detail: `exceeded ${limitRpm} rpm; retry after ${rate.retryAfterSeconds}s`,
      });
      return this.finalize({
        input,
        traceId,
        spanId,
        agentId: agent?.id ?? null,
        serverId: server?.id ?? null,
        decision: "RATE_LIMITED",
        riskScore: 45,
        matchedPolicyId: null,
        matchedPolicyName: null,
        reason: `Rate limit exceeded (${limitRpm} RPM). Retry after ${rate.retryAfterSeconds}s.`,
        dlpFindings: [],
        redactedArgs: scanAndRedact(input.arguments).redacted,
        redactedResult: null,
        spans,
        totalMs: roundMs(performance.now() - startMs),
        estimatedCostUsd: 0,
        approval: null,
      });
    }

    spans.push({
      stage: "rate_limiter",
      status: "ok",
      durationMs: roundMs(performance.now() - s2),
      detail: `${rate.remaining} tokens left`,
    });

    // Stage 3: DLP & Secret Redaction
    const s3 = performance.now();
    const dlp = scanAndRedact(input.arguments, { redactEmails: true });
    spans.push({
      stage: "dlp_scanner",
      status: dlp.findings.length > 0 ? "warn" : "ok",
      durationMs: roundMs(performance.now() - s3),
      detail: `${dlp.findings.length} finding(s)`,
    });

    // Stage 4: Dynamic risk scoring + declarative policy engine
    const s4 = performance.now();
    const baseRisk = toolDef?.baseRiskScore ?? 35;
    const riskScore = computeDynamicRiskScore(
      baseRisk,
      input.toolName,
      input.arguments,
      dlp.findings.length,
      dlp.hasCriticalOrHigh,
    );
    const policies = this.repo.listPolicies(input.tenantId);
    const policyResult = evaluatePolicies(policies, {
      serverName: input.serverName,
      toolName: input.toolName,
      role: effectiveRole,
      riskScore,
      arguments: input.arguments,
    });

    let decision: TraceDecision = policyResult.action;
    if (decision === "ALLOW" && dlp.findings.length > 0) {
      decision = "REDACT";
    }

    spans.push({
      stage: "policy_engine",
      status:
        decision === "DENY"
          ? "blocked"
          : decision === "REQUIRE_APPROVAL" || decision === "REDACT"
            ? "warn"
            : "ok",
      durationMs: roundMs(performance.now() - s4),
      detail: policyResult.matchedPolicy?.name ?? `risk=${riskScore}`,
    });

    // Stage 5: Execute or halt
    const s5 = performance.now();
    let redactedResult: Record<string, unknown> | null = null;
    let approval: ApprovalRecord | null = null;

    if (decision === "ALLOW" || decision === "REDACT") {
      if (input.dryRun) {
        redactedResult = {
          dryRun: true,
          message: "Simulated execution skipped upstream side effects.",
          redactedInputPreview: dlp.redacted,
        };
      } else {
        const rawOut = executeSandboxTool(input.serverName, input.toolName, dlp.redacted);
        redactedResult = scanAndRedact(rawOut).redacted;
      }
      spans.push({
        stage: "upstream_execution",
        status: "ok",
        durationMs: roundMs(performance.now() - s5),
        detail: input.dryRun ? "dry-run simulated" : "sandbox executed",
      });
    } else if (decision === "REQUIRE_APPROVAL") {
      if (!input.dryRun) {
        approval = this.repo.createApproval({
          tenantId: input.tenantId,
          traceId,
          agentId: agent?.id ?? null,
          agentName: input.agentName,
          serverName: input.serverName,
          toolName: input.toolName,
          riskScore,
          matchedPolicyName: policyResult.matchedPolicy?.name ?? "Default High-Risk Safeguard",
          reason: policyResult.reason,
          redactedArgs: dlp.redacted,
          expiresAt: new Date(Date.now() + 24 * 3600_000).toISOString(),
        });
      }
      spans.push({
        stage: "upstream_execution",
        status: "warn",
        durationMs: roundMs(performance.now() - s5),
        detail: input.dryRun
          ? "would enqueue HITL approval"
          : `queued approval ${approval?.id ?? ""}`,
      });
    } else {
      spans.push({
        stage: "upstream_execution",
        status: "blocked",
        durationMs: roundMs(performance.now() - s5),
        detail: "halted by policy",
      });
    }

    const totalMs = roundMs(performance.now() - startMs);
    const estimatedCostUsd = decision === "DENY" ? 0 : (toolDef?.estimatedCostUsd ?? 0.002);

    return this.finalize({
      input,
      traceId,
      spanId,
      agentId: agent?.id ?? null,
      serverId: server?.id ?? null,
      decision,
      riskScore,
      matchedPolicyId: policyResult.matchedPolicy?.id ?? null,
      matchedPolicyName: policyResult.matchedPolicy?.name ?? null,
      reason: policyResult.reason,
      dlpFindings: dlp.findings,
      redactedArgs: dlp.redacted,
      redactedResult,
      spans,
      totalMs,
      estimatedCostUsd,
      approval,
    });
  }

  handleJsonRpc(
    tenantId: string,
    actorEmail: string,
    actorRole: Role,
    request: { id?: string | number | null; method: string; params?: Record<string, unknown> },
  ): Record<string, unknown> {
    const id = request.id ?? null;

    switch (request.method) {
      case "ping":
        return { jsonrpc: "2.0", id, result: {} };

      case "initialize":
        return {
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion: "2025-03-26",
            serverInfo: { name: "agentgate-mcp", version: APP_VERSION },
            capabilities: {
              tools: { listChanged: false },
              resources: { subscribe: false, listChanged: false },
            },
          },
        };

      case "tools/list": {
        const servers = this.repo.listServers(tenantId);
        const tools = servers.flatMap((s) =>
          s.tools.map((t) => ({
            name: `${s.name}__${t.name}`,
            description: `[${s.name} | risk=${t.riskLevel}] ${t.description}`,
            inputSchema: t.inputSchema,
            _meta: {
              ui: { resourceUri: MCP_APP_URI },
              riskLevel: t.riskLevel,
              server: s.name,
            },
          })),
        );
        return { jsonrpc: "2.0", id, result: { tools } };
      }

      case "resources/list":
        return {
          jsonrpc: "2.0",
          id,
          result: {
            resources: [
              {
                uri: MCP_APP_URI,
                name: "AgentGate Trace & Policy Inspector",
                mimeType: MCP_APP_MIME,
                description:
                  "Interactive UI resource displaying intercepted MCP traces and policy decisions.",
              },
            ],
          },
        };

      case "resources/read": {
        const uri = request.params?.uri;
        if (uri !== MCP_APP_URI) {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32002, message: `Unknown resource URI: ${String(uri)}` },
          };
        }
        return {
          jsonrpc: "2.0",
          id,
          result: {
            contents: [
              {
                uri: MCP_APP_URI,
                mimeType: MCP_APP_MIME,
                text: buildMcpAppHtml(),
              },
            ],
          },
        };
      }

      case "tools/call": {
        const rawName = typeof request.params?.name === "string" ? request.params.name : "";
        const args =
          request.params?.arguments && typeof request.params.arguments === "object"
            ? (request.params.arguments as Record<string, unknown>)
            : {};
        const sepIdx = rawName.indexOf("__");
        const serverName = sepIdx > 0 ? rawName.slice(0, sepIdx) : "unknown";
        const toolName = sepIdx > 0 ? rawName.slice(sepIdx + 2) : rawName;
        const agentName =
          typeof request.params?.agentName === "string"
            ? request.params.agentName
            : "mcp-jsonrpc-client";

        const outcome = this.invoke({
          tenantId,
          agentName,
          serverName,
          toolName,
          arguments: args,
          actorEmail,
          actorRole,
        });

        const isError =
          outcome.decision === "DENY" ||
          outcome.decision === "QUARANTINED" ||
          outcome.decision === "RATE_LIMITED";

        return {
          jsonrpc: "2.0",
          id,
          result: {
            isError,
            content: [
              {
                type: "text",
                text: JSON.stringify(
                  {
                    decision: outcome.decision,
                    traceId: outcome.trace.traceId,
                    riskScore: outcome.trace.riskScore,
                    reason: outcome.trace.reason,
                    approvalId: outcome.approval?.id ?? null,
                    dlpFindings: outcome.trace.dlpFindings.length,
                    result: outcome.result,
                  },
                  null,
                  2,
                ),
              },
            ],
            structuredContent: {
              trace: outcome.trace,
              approval: outcome.approval,
            },
          },
        };
      }

      default:
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32601, message: `Method not found: ${request.method}` },
        };
    }
  }

  private finalize(params: {
    input: GatewayInvokeInput;
    traceId: string;
    spanId: string;
    agentId: string | null;
    serverId: string | null;
    decision: TraceDecision;
    riskScore: number;
    matchedPolicyId: string | null;
    matchedPolicyName: string | null;
    reason: string;
    dlpFindings: ToolTraceRecord["dlpFindings"];
    redactedArgs: Record<string, unknown>;
    redactedResult: Record<string, unknown> | null;
    spans: PipelineSpan[];
    totalMs: number;
    estimatedCostUsd: number;
    approval: ApprovalRecord | null;
  }): GatewayInvokeOutput {
    if (params.input.dryRun) {
      const virtualTrace: ToolTraceRecord = {
        id: "dry-run",
        tenantId: params.input.tenantId,
        traceId: params.traceId,
        spanId: params.spanId,
        agentId: params.agentId,
        agentName: params.input.agentName,
        serverId: params.serverId,
        serverName: params.input.serverName,
        toolName: params.input.toolName,
        decision: params.decision,
        riskScore: params.riskScore,
        matchedPolicyId: params.matchedPolicyId,
        matchedPolicyName: params.matchedPolicyName,
        reason: params.reason,
        dlpFindings: params.dlpFindings,
        redactedArgs: params.redactedArgs,
        redactedResult: params.redactedResult,
        pipelineSpans: params.spans,
        latencyMs: params.totalMs,
        estimatedCostUsd: params.estimatedCostUsd,
        createdAt: new Date().toISOString(),
      };
      return {
        trace: virtualTrace,
        approval: null,
        decision: params.decision,
        result: params.redactedResult,
      };
    }

    const trace = this.repo.insertTrace({
      tenantId: params.input.tenantId,
      traceId: params.traceId,
      spanId: params.spanId,
      agentId: params.agentId,
      agentName: params.input.agentName,
      serverId: params.serverId,
      serverName: params.input.serverName,
      toolName: params.input.toolName,
      decision: params.decision,
      riskScore: params.riskScore,
      matchedPolicyId: params.matchedPolicyId,
      matchedPolicyName: params.matchedPolicyName,
      reason: params.reason,
      dlpFindings: params.dlpFindings,
      redactedArgs: params.redactedArgs,
      redactedResult: params.redactedResult,
      pipelineSpans: params.spans,
      latencyMs: params.totalMs,
      estimatedCostUsd: params.estimatedCostUsd,
    });

    if (params.agentId) {
      const blocked =
        params.decision === "DENY" ||
        params.decision === "QUARANTINED" ||
        params.decision === "RATE_LIMITED";
      this.repo.recordAgentCall(params.input.tenantId, params.agentId, blocked);
    }

    if (params.matchedPolicyId) {
      this.repo.incrementPolicyHit(params.input.tenantId, params.matchedPolicyId);
    }

    if (
      params.decision === "DENY" ||
      params.decision === "REQUIRE_APPROVAL" ||
      params.decision === "QUARANTINED"
    ) {
      this.repo.appendAudit({
        tenantId: params.input.tenantId,
        actorEmail: params.input.actorEmail,
        actorRole: params.input.actorRole,
        action: `mcp.${params.decision.toLowerCase()}`,
        resourceType: "tool_trace",
        resourceId: trace.id,
        summary: `${params.decision}: ${params.input.agentName} -> ${params.input.serverName}.${params.input.toolName} (risk ${params.riskScore})`,
        metadata: {
          traceId: trace.traceId,
          policy: params.matchedPolicyName,
          dlpFindings: params.dlpFindings.length,
        },
      });
    }

    return {
      trace,
      approval: params.approval,
      decision: params.decision,
      result: params.redactedResult,
    };
  }
}

function roundMs(value: number): number {
  return Number(Math.max(0.01, value).toFixed(2));
}
