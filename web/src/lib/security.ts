export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type IncidentStatus = "NEW" | "INVESTIGATING" | "CONTAINED" | "RESOLVED";

export type Incident = {
  id: string; number: number; title: string; severity: Severity; status: IncidentStatus; resolution: string | null;
  subjectType: "IDENTITY" | "WORKLOAD" | "IP" | "ACCOUNT"; subjectKey: string; subjectName: string; identityId: string | null; workloadId: string | null;
  assigneeId: string | null; assigneeName: string | null; openedAt: string; lastAlertAt: string; acknowledgedAt: string | null;
  containedAt: string | null; resolvedAt: string | null; alerts: number; rules: string[]; techniques: string[]; ackDueAt: string; overdue: boolean;
};

export type Alert = {
  id: string; ruleKey: string; ruleName: string; severity: Severity; incidentId: string; incidentNumber: number; subjectType: string;
  subjectName: string; ip: string | null; summary: string; evidence: Record<string, unknown>; mitreTechnique: string | null;
  mitreName: string | null; mitreTactic: string | null; at: string;
};

export type TimelineEvent = { id: number; kind: "ALERT" | "STATUS" | "NOTE" | "ACTION" | "ASSIGN"; actor: string; text: string; details: Record<string, unknown>; at: string };

export type IncidentDetail = {
  incident: Incident; alerts: Alert[]; timeline: TimelineEvent[]; subject: Record<string, unknown>;
  availableActions: Action[]; blockableIp: string | null;
};

export type Action = "REVOKE_SESSIONS" | "SUSPEND_IDENTITY" | "BLOCK_IP" | "SUSPEND_WORKLOAD";

export const ACTION: Record<Action, { label: string; done: string; explain: string }> = {
  REVOKE_SESSIONS: { label: "Sign out everywhere", done: "Signed out", explain: "Ends their Janus sessions and tokens now, and tells connected apps (Rampart) to end theirs." },
  SUSPEND_IDENTITY: { label: "Suspend the person", done: "Suspended", explain: "They can't sign in anywhere until someone resumes them. Downstream accounts are deactivated by provisioning." },
  BLOCK_IP: { label: "Block the IP address", done: "Blocked", explain: "Refused at sign-in and at the token endpoint for 24 hours, before any password is checked." },
  SUSPEND_WORKLOAD: { label: "Suspend the workload", done: "Suspended", explain: "The kill switch: its tokens stop working now and it can't get new ones." },
};

export const RESOLUTION: Record<string, string> = { TRUE_POSITIVE: "Real attack", BENIGN: "Benign, expected activity", FALSE_POSITIVE: "False positive" };

export type Rule = {
  key: string; name: string; description: string; source: "SIGN_IN" | "GOVERNANCE" | "WORKLOAD" | "VAULT"; severity: Severity; threshold: number;
  windowMinutes: number; mitreTechnique: string | null; mitreName: string | null; mitreTactic: string | null; enabled: boolean;
  autoResponse: Action[]; updatedAt: string; alerts7d: number;
};

export const SOURCE: Record<Rule["source"], string> = {
  SIGN_IN: "Sign-ins", GOVERNANCE: "Access changes", WORKLOAD: "Service accounts and AI agents", VAULT: "Privileged access (Rampart)",
};

export type Destination = {
  id: string; name: string; kind: "SPLUNK_HEC" | "WEBHOOK"; url: string; splunkIndex: string | null; enabled: boolean; createdAt: string;
  lastSuccessAt: string | null; lastError: string | null; lastErrorAt: string | null; delivered: number; backlog: number; oldestPending: string | null;
};

export type Receiver = {
  id: string; name: string; appId: string | null; appName: string | null; endpoint: string; audience: string; enabled: boolean; createdAt: string;
  lastSuccessAt: string | null; lastError: string | null; lastErrorAt: string | null; delivered: number; pending: number;
};

export type Source = { source: string; events: number; lastEventAt: string; lastReceivedAt: string };
export type SentSignal = { id: number; receiver: string; jti: string; eventType: string; subject: string; reason: string | null; status: number | null; at: string };
export type Blocked = { ip: string; reason: string; incidentId: string | null; incidentNumber: number | null; createdBy: string; createdAt: string; expiresAt: string | null };

export const SIGNAL_NAME: Record<string, string> = {
  "https://schemas.openid.net/secevent/caep/event-type/session-revoked": "Session revoked",
  "https://schemas.openid.net/secevent/caep/event-type/risk-level-change": "Risk level changed",
  "https://schemas.openid.net/secevent/risc/event-type/account-disabled": "Account disabled",
  "https://schemas.openid.net/secevent/risc/event-type/account-enabled": "Account enabled",
};

/** Delivery health for an outbound integration: failing if the last error is newer than the last success. */
export function health(d: { enabled: boolean; lastSuccessAt: string | null; lastErrorAt: string | null }): "off" | "failing" | "ok" | "waiting" {
  if (!d.enabled) return "off";
  if (d.lastErrorAt && (!d.lastSuccessAt || d.lastErrorAt > d.lastSuccessAt)) return "failing";
  return d.lastSuccessAt ? "ok" : "waiting";
}

export function minutes(m: number): string {
  if (m % 1440 === 0) return m === 1440 ? "1 day" : `${m / 1440} days`;
  if (m % 60 === 0) return m === 60 ? "1 hour" : `${m / 60} hours`;
  return `${m} min`;
}
