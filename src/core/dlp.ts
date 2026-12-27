import type { DlpFinding } from "../shared/types.js";

interface DlpRule {
  kind: string;
  severity: "medium" | "high" | "critical";
  regex: RegExp;
  validator?: (match: string) => boolean;
}

function passesLuhn(raw: string): boolean {
  const digits = raw.replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19) {
    return false;
  }
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    const ch = digits.charCodeAt(i) - 48;
    if (ch < 0 || ch > 9) return false;
    let d = ch;
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

const DLP_RULES: readonly DlpRule[] = [
  {
    kind: "aws_access_key",
    severity: "critical",
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    kind: "openai_api_key",
    severity: "critical",
    regex: /\bsk-[a-zA-Z0-9_-]{20,}\b/g,
  },
  {
    kind: "github_token",
    severity: "critical",
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
  },
  {
    kind: "jwt_token",
    severity: "high",
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
  {
    kind: "bearer_secret",
    severity: "high",
    regex: /\bBearer\s+[A-Za-z0-9\-._~+/]{20,}=*/gi,
  },
  {
    kind: "private_key_block",
    severity: "critical",
    regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  },
  {
    kind: "credit_card",
    severity: "critical",
    regex: /\b(?:\d[ -]*?){13,19}\b/g,
    validator: passesLuhn,
  },
  {
    kind: "indonesia_nik",
    severity: "high",
    regex: /\b(?:1[1-9]|21|3[1-6]|5[1-3]|6[1-5]|7[1-6]|8[1-2]|9[1-4])\d{14}\b/g,
    validator: isPlausibleIndonesiaNik,
  },
  {
    kind: "email_pii",
    severity: "medium",
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
];

function isPlausibleIndonesiaNik(raw: string): boolean {
  if (!/^\d{16}$/.test(raw)) return false;
  const dayRaw = Number(raw.slice(6, 8));
  const month = Number(raw.slice(8, 10));
  const day = dayRaw > 40 ? dayRaw - 40 : dayRaw;
  return month >= 1 && month <= 12 && day >= 1 && day <= 31;
}

function previewMatch(raw: string): string {
  if (raw.length <= 6) return "***";
  return `${raw.slice(0, 3)}…${raw.slice(-2)}`;
}

function redactString(
  input: string,
  path: string,
  findings: DlpFinding[],
  redactEmails: boolean,
): string {
  let output = input;
  for (const rule of DLP_RULES) {
    if (rule.kind === "email_pii" && !redactEmails) {
      continue;
    }
    const re = new RegExp(rule.regex.source, rule.regex.flags);
    output = output.replace(re, (matched) => {
      if (rule.validator && !rule.validator(matched)) {
        return matched;
      }
      findings.push({
        kind: rule.kind,
        path,
        severity: rule.severity,
        preview: previewMatch(matched),
      });
      return `[REDACTED:${rule.kind.toUpperCase()}]`;
    });
  }
  return output;
}

function walkAndRedact(
  value: unknown,
  path: string,
  findings: DlpFinding[],
  redactEmails: boolean,
): unknown {
  if (typeof value === "string") {
    return redactString(value, path, findings, redactEmails);
  }
  if (Array.isArray(value)) {
    return value.map((item, idx) => walkAndRedact(item, `${path}[${idx}]`, findings, redactEmails));
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const nextPath = path ? `${path}.${k}` : k;
      if (/(password|secret|api_?key|access_?token|private_?key|authorization)/i.test(k)) {
        if (typeof v === "string" && v.length > 0 && !v.startsWith("[REDACTED:")) {
          findings.push({
            kind: "sensitive_field",
            path: nextPath,
            severity: "high",
            preview: previewMatch(v),
          });
          out[k] = "[REDACTED:SENSITIVE_FIELD]";
          continue;
        }
      }
      out[k] = walkAndRedact(v, nextPath, findings, redactEmails);
    }
    return out;
  }
  return value;
}

export interface DlpScanResult<T> {
  redacted: T;
  findings: DlpFinding[];
  hasCriticalOrHigh: boolean;
}

export function scanAndRedact<T>(
  payload: T,
  options: { redactEmails?: boolean } = {},
): DlpScanResult<T> {
  const findings: DlpFinding[] = [];
  const redacted = walkAndRedact(payload, "", findings, options.redactEmails ?? false) as T;
  const hasCriticalOrHigh = findings.some(
    (f) => f.severity === "critical" || f.severity === "high",
  );
  return { redacted, findings, hasCriticalOrHigh };
}
