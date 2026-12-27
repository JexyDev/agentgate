import type { AgentStatus, ApprovalStatus } from "../shared/types.js";

const APPROVAL_TRANSITIONS: Record<ApprovalStatus, readonly ApprovalStatus[]> = {
  pending: ["approved", "rejected", "expired"],
  approved: ["executed"],
  rejected: [],
  executed: [],
  expired: [],
};

const AGENT_TRANSITIONS: Record<AgentStatus, readonly AgentStatus[]> = {
  active: ["quarantined", "retired"],
  quarantined: ["active", "retired"],
  retired: [],
};

export function assertApprovalTransition(from: ApprovalStatus, to: ApprovalStatus): void {
  const allowed = APPROVAL_TRANSITIONS[from];
  if (!allowed.includes(to)) {
    throw new Error(`Invalid approval state transition: ${from} -> ${to}`);
  }
}

export function assertAgentTransition(from: AgentStatus, to: AgentStatus): void {
  const allowed = AGENT_TRANSITIONS[from];
  if (!allowed.includes(to)) {
    throw new Error(`Invalid agent state transition: ${from} -> ${to}`);
  }
}
