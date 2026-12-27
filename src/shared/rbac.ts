import type { Role } from "./types.js";

export type Permission =
  | "dashboard:read"
  | "traces:read"
  | "simulator:run"
  | "approvals:read"
  | "approvals:decide"
  | "policies:read"
  | "policies:write"
  | "servers:read"
  | "servers:write"
  | "agents:read"
  | "agents:write"
  | "agents:quarantine"
  | "vault:read"
  | "vault:write"
  | "webhooks:read"
  | "webhooks:write"
  | "audit:read"
  | "audit:verify"
  | "audit:export"
  | "members:read"
  | "members:write"
  | "api_keys:read"
  | "api_keys:write"
  | "mcp:invoke";

export const ALL_ROLES: readonly Role[] = [
  "owner",
  "security_admin",
  "developer",
  "approver",
  "auditor",
] as const;

export const ROLE_PERMISSIONS: Record<Role, readonly Permission[]> = {
  owner: [
    "dashboard:read",
    "traces:read",
    "simulator:run",
    "approvals:read",
    "approvals:decide",
    "policies:read",
    "policies:write",
    "servers:read",
    "servers:write",
    "agents:read",
    "agents:write",
    "agents:quarantine",
    "vault:read",
    "vault:write",
    "webhooks:read",
    "webhooks:write",
    "audit:read",
    "audit:verify",
    "audit:export",
    "members:read",
    "members:write",
    "api_keys:read",
    "api_keys:write",
    "mcp:invoke",
  ],
  security_admin: [
    "dashboard:read",
    "traces:read",
    "simulator:run",
    "approvals:read",
    "approvals:decide",
    "policies:read",
    "policies:write",
    "servers:read",
    "servers:write",
    "agents:read",
    "agents:write",
    "agents:quarantine",
    "vault:read",
    "vault:write",
    "webhooks:read",
    "webhooks:write",
    "audit:read",
    "audit:verify",
    "audit:export",
    "members:read",
    "api_keys:read",
    "api_keys:write",
    "mcp:invoke",
  ],
  developer: [
    "dashboard:read",
    "traces:read",
    "simulator:run",
    "approvals:read",
    "policies:read",
    "servers:read",
    "servers:write",
    "agents:read",
    "agents:write",
    "webhooks:read",
    "api_keys:read",
    "mcp:invoke",
  ],
  approver: [
    "dashboard:read",
    "traces:read",
    "approvals:read",
    "approvals:decide",
    "policies:read",
    "servers:read",
    "agents:read",
    "audit:read",
  ],
  auditor: [
    "dashboard:read",
    "traces:read",
    "approvals:read",
    "policies:read",
    "servers:read",
    "agents:read",
    "vault:read",
    "webhooks:read",
    "audit:read",
    "audit:verify",
    "audit:export",
    "members:read",
  ],
};

export function hasPermission(role: string, permission: Permission): boolean {
  if (!(role in ROLE_PERMISSIONS)) {
    return false;
  }
  const perms = ROLE_PERMISSIONS[role as Role];
  return perms.includes(permission);
}

export function getRoleMatrix(): Record<Role, Record<Permission, boolean>> {
  const allPermissions: Permission[] = [...ROLE_PERMISSIONS.owner];
  const matrix = {} as Record<Role, Record<Permission, boolean>>;
  for (const role of ALL_ROLES) {
    const entry = {} as Record<Permission, boolean>;
    for (const perm of allPermissions) {
      entry[perm] = hasPermission(role, perm);
    }
    matrix[role] = entry;
  }
  return matrix;
}
