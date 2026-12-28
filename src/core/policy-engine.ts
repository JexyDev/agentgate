import type { ArgPattern, PolicyAction, PolicyRecord, Role } from "../shared/types.js";

export interface PolicyEvaluationContext {
  serverName: string;
  toolName: string;
  role: Role;
  riskScore: number;
  arguments: Record<string, unknown>;
}

export interface PolicyEvaluationResult {
  action: PolicyAction;
  matchedPolicy: PolicyRecord | null;
  reason: string;
}

const globRegexCache = new Map<string, RegExp[]>();

function compileGlobBranches(pattern: string): RegExp[] {
  const key = pattern.trim().toLowerCase();
  const cached = globRegexCache.get(key);
  if (cached) {
    return cached;
  }
  const branches = key
    .split("|")
    .map((b) => b.trim())
    .filter(Boolean)
    .map((branch) => {
      const escaped = branch
        .replace(/[.+^${}()|[\]\\]/g, "\\$&")
        .replace(/\*/g, ".*")
        .replace(/\?/g, ".");
      return new RegExp(`^${escaped}$`);
    });
  // Bound cache size defensively against unbounded dynamic patterns.
  if (globRegexCache.size > 1000) {
    globRegexCache.clear();
  }
  globRegexCache.set(key, branches);
  return branches;
}

export function matchGlob(pattern: string, value: string): boolean {
  const branches = compileGlobBranches(pattern);
  if (branches.length === 0) return false;
  const lowered = value.toLowerCase();
  return branches.some((regex) => regex.test(lowered));
}

function getNestedValue(obj: Record<string, unknown>, fieldPath: string): unknown {
  if (fieldPath === "*") {
    return JSON.stringify(obj);
  }
  const segments = fieldPath.split(".");
  let current: unknown = obj;
  for (const segment of segments) {
    if (
      segment === "__proto__" ||
      segment === "constructor" ||
      segment === "prototype" ||
      current === null ||
      typeof current !== "object" ||
      !Object.prototype.hasOwnProperty.call(current, segment)
    ) {
      return undefined;
    }
    current = (current as Record<string, unknown>)[segment];
  }
  return current;
}

function matchesArgPattern(args: Record<string, unknown>, pattern: ArgPattern): boolean {
  const val = getNestedValue(args, pattern.field);
  if (val === undefined) {
    return false;
  }
  const text = typeof val === "string" ? val : JSON.stringify(val);
  switch (pattern.operator) {
    case "equals":
      return text.toLowerCase() === pattern.value.toLowerCase();
    case "contains":
      return text.toLowerCase().includes(pattern.value.toLowerCase());
    case "regex": {
      try {
        // Bound pattern length defensively to avoid pathological regex input.
        if (pattern.value.length > 160) return false;
        const re = new RegExp(pattern.value, "i");
        return re.test(text.slice(0, 4096));
      } catch {
        return false;
      }
    }
    default: {
      const _exhaustive: never = pattern.operator;
      throw new Error(`Unhandled argument pattern operator: ${String(_exhaustive)}`);
    }
  }
}

export function evaluatePolicies(
  policies: readonly PolicyRecord[],
  ctx: PolicyEvaluationContext,
): PolicyEvaluationResult {
  const sorted = [...policies].filter((p) => p.enabled).sort((a, b) => a.priority - b.priority);

  for (const policy of sorted) {
    if (!matchGlob(policy.matchServerGlob, ctx.serverName)) continue;
    if (!matchGlob(policy.matchToolGlob, ctx.toolName)) continue;
    if (policy.matchRole !== null && policy.matchRole !== ctx.role) continue;
    if (ctx.riskScore < policy.minRiskScore) continue;
    if (policy.argPatterns.length > 0) {
      const allMatched = policy.argPatterns.every((p) => matchesArgPattern(ctx.arguments, p));
      if (!allMatched) continue;
    }
    return {
      action: policy.action,
      matchedPolicy: policy,
      reason: `Matched policy "${policy.name}" (priority ${policy.priority}) -> ${policy.action}`,
    };
  }

  // Fail-safe default: high risk without explicit allow requires human approval.
  if (ctx.riskScore >= 75) {
    return {
      action: "REQUIRE_APPROVAL",
      matchedPolicy: null,
      reason: `No explicit policy matched; default safeguard escalated risk score ${ctx.riskScore} to REQUIRE_APPROVAL`,
    };
  }

  return {
    action: "ALLOW",
    matchedPolicy: null,
    reason: "No blocking policy matched; allowed under tenant baseline",
  };
}

export function computeDynamicRiskScore(
  baseRiskScore: number,
  toolName: string,
  args: Record<string, unknown>,
  dlpFindingCount: number,
  hasCriticalOrHighDlp: boolean,
): number {
  let score = baseRiskScore;
  const serialized = `${toolName} ${JSON.stringify(args)}`.toLowerCase();

  if (
    /\b(drop\s+table|truncate\s+table|delete\s+from|rm\s+-rf|mkfs|chmod\s+777)\b/.test(serialized)
  ) {
    score += 45;
  }
  if (/\b(prod|production|master|payroll|stripe_live|refund_all)\b/.test(serialized)) {
    score += 20;
  }
  if (/\b(sudo|eval\(|exec\(|curl\s+.*\|\s*sh)\b/.test(serialized)) {
    score += 30;
  }
  if (dlpFindingCount > 0) {
    score += hasCriticalOrHighDlp ? 25 : 10;
  }

  return Math.max(0, Math.min(100, Math.round(score)));
}
