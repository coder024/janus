export type WorkloadKind = "AI_AGENT" | "SERVICE" | "INTEGRATION";
export type Workload = {
  id: string; name: string; kind: WorkloadKind; purpose: string; environment: string; ownerId: string; ownerName: string; ownerStatus: string;
  backupOwnerId: string | null; backupOwnerName: string | null; status: "ACTIVE" | "SUSPENDED" | "RETIRED"; statusReason: string | null;
  clientId: string; secretCreatedAt: string; delegation: boolean; hostAppId: string | null; hostAppName: string | null; model: string | null;
  runtime: string | null; tokenMinutes: number; expiresAt: string; attestedAt: string; lastUsedAt: string | null; createdAt: string;
  scopes: number; highRiskScopes: number;
};
export type Scope = { id: string; appId: string; appName: string; name: string; description: string | null; risk: "LOW" | "MEDIUM" | "HIGH";
  entitlementId: string | null; entitlementName: string | null; workloads: number };
export type WGrant = { scopeId: string; scope: string; appName: string; risk: string; description: string | null; justification: string;
  grantedBy: string; grantedAt: string; expiresAt: string | null; lastUsedAt: string | null; uses: number };
export type WEvent = { id: number; workloadId: string | null; workloadName: string | null; clientId: string; grantType: string;
  onBehalfOf: string | null; onBehalfOfName: string | null; scopes: string[]; result: "ISSUED" | "DENIED"; reason: string | null; ip: string | null; at: string };
export type Finding = { type: string; severity: "HIGH" | "MEDIUM" | "LOW"; workloadId: string; workloadName: string; scope: string | null;
  scopeId: string | null; message: string; action: string };

export const KIND: Record<WorkloadKind, string> = { AI_AGENT: "AI agent", SERVICE: "Service account", INTEGRATION: "Integration" };
export const FINDING: Record<string, string> = {
  UNUSED_SCOPE: "Unused scope", IDLE: "Not used", STALE_SECRET: "Old secret", ATTESTATION_DUE: "Owner hasn't confirmed",
  EXPIRING: "Ending soon", ORPHANED: "Owner left", AGENT_ACTS_ALONE: "Agent acts alone",
};
