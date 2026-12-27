import { sha256Hex } from "./crypto.js";
import type { AuditLogRecord } from "../shared/types.js";

export const GENESIS_HASH = "0".repeat(64);

export interface AuditHashInput {
  tenantId: string;
  seq: number;
  actorEmail: string;
  actorRole: string;
  action: string;
  resourceType: string;
  resourceId: string;
  summary: string;
  metadata: Record<string, unknown>;
  prevHash: string;
  createdAt: string;
}

export function computeAuditHash(input: AuditHashInput): string {
  const canonical = JSON.stringify({
    tenantId: input.tenantId,
    seq: input.seq,
    actorEmail: input.actorEmail,
    actorRole: input.actorRole,
    action: input.action,
    resourceType: input.resourceType,
    resourceId: input.resourceId,
    summary: input.summary,
    metadata: input.metadata,
    prevHash: input.prevHash,
    createdAt: input.createdAt,
  });
  return sha256Hex(canonical);
}

export interface AuditVerificationResult {
  valid: boolean;
  totalEntries: number;
  brokenAtSeq: number | null;
  reason: string | null;
  latestHash: string;
}

export function verifyAuditChain(entries: readonly AuditLogRecord[]): AuditVerificationResult {
  const ordered = [...entries].sort((a, b) => a.seq - b.seq);
  let expectedPrev = GENESIS_HASH;

  for (let i = 0; i < ordered.length; i += 1) {
    const entry = ordered[i];
    if (!entry) continue;
    const expectedSeq = i + 1;

    if (entry.seq !== expectedSeq) {
      return {
        valid: false,
        totalEntries: ordered.length,
        brokenAtSeq: entry.seq,
        reason: `Sequence gap detected: expected seq ${expectedSeq}, found ${entry.seq}`,
        latestHash: expectedPrev,
      };
    }

    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        totalEntries: ordered.length,
        brokenAtSeq: entry.seq,
        reason: `Previous hash mismatch at seq ${entry.seq}`,
        latestHash: expectedPrev,
      };
    }

    const recomputed = computeAuditHash({
      tenantId: entry.tenantId,
      seq: entry.seq,
      actorEmail: entry.actorEmail,
      actorRole: entry.actorRole,
      action: entry.action,
      resourceType: entry.resourceType,
      resourceId: entry.resourceId,
      summary: entry.summary,
      metadata: entry.metadata,
      prevHash: entry.prevHash,
      createdAt: entry.createdAt,
    });

    if (recomputed !== entry.entryHash) {
      return {
        valid: false,
        totalEntries: ordered.length,
        brokenAtSeq: entry.seq,
        reason: `Entry hash mismatch (tampered payload) at seq ${entry.seq}`,
        latestHash: expectedPrev,
      };
    }

    expectedPrev = entry.entryHash;
  }

  return {
    valid: true,
    totalEntries: ordered.length,
    brokenAtSeq: null,
    reason: null,
    latestHash: expectedPrev,
  };
}
