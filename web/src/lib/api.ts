// Client for the Janus console API. Session cookie + CSRF: Spring sets XSRF-TOKEN, we echo it in X-XSRF-TOKEN.

export type Problem = { status: number; code: string; detail: string; fields?: Record<string, string> };

export class ApiError extends Error {
  constructor(public problem: Problem) {
    super(problem.detail);
  }
}

function csrf(): string | undefined {
  const m = document.cookie.match(/(?:^|; )XSRF-TOKEN=([^;]+)/);
  return m ? decodeURIComponent(m[1]) : undefined;
}

let csrfPrimed = false;

export async function request<T>(method: string, path: string, body?: unknown, form?: FormData): Promise<T> {
  if (method !== "GET" && !csrf() && !csrfPrimed) {
    csrfPrimed = true;
    await fetch("/api/session", { credentials: "same-origin" });
  }
  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const token = csrf();
  if (method !== "GET" && token) headers["X-XSRF-TOKEN"] = token;
  const res = await fetch(path, {
    method, headers, credentials: "same-origin",
    body: form ?? (body !== undefined ? JSON.stringify(body) : undefined),
  });
  const text = await res.text();
  let data: unknown = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (res.status === 401 && !path.startsWith("/api/session")) window.dispatchEvent(new Event("janus:signed-out"));
  if (!res.ok) {
    const p = (data ?? {}) as Partial<Problem>;
    const detail = p.detail ?? (res.status === 403 ? "You don't have permission to do that." : "Something went wrong. Try again.");
    throw new ApiError({ status: res.status, code: p.code ?? `HTTP_${res.status}`, detail, fields: p.fields });
  }
  return data as T;
}

export const get = <T,>(path: string) => request<T>("GET", path);
export const post = <T,>(path: string, body?: unknown) => request<T>("POST", path, body ?? {});
export const put = <T,>(path: string, body: unknown) => request<T>("PUT", path, body);
export const patch = <T,>(path: string, body: unknown) => request<T>("PATCH", path, body);
export const del = <T,>(path: string) => request<T>("DELETE", path);
export const upload = <T,>(path: string, form: FormData) => request<T>("POST", path, undefined, form);

// ---------------------------------------------------------------- types
export type Me = { id: string; username: string; displayName: string; consoleRole: "USER" | "AUDITOR" | "ADMIN"; mfa: boolean; mfaEnrolled: boolean; directReports: number };
export type SessionState = {
  authenticated: boolean; me: Me | null; pending: "MFA" | "MFA_ENROLL" | null; mfaMethods: ("TOTP" | "PASSKEY")[]; appName: string | null;
};
export type SignInOptions = { passwordReset: boolean; orgName: string; providers: { id: string; name: string; kind: "MICROSOFT" | "GOOGLE" | "OIDC" }[] };
export type Passkey = { id: string; name: string; transports: string | null; createdAt: string; lastUsedAt: string | null };
export type Step = { next: "DONE" | "MFA" | "MFA_ENROLL"; redirect: string | null; appName: string | null };

export type Identity = {
  id: string; username: string; displayName: string; givenName: string | null; familyName: string | null; employeeId: string | null;
  department: string | null; title: string | null; location: string | null; employeeType: string; managerId: string | null;
  status: "STAGED" | "ACTIVE" | "SUSPENDED" | "TERMINATED"; source: string; externalId: string | null; consoleRole: string;
  hasPassword: boolean; mfaEnrolled: boolean; startDate: string | null; endDate: string | null; lastLoginAt: string | null; createdAt: string;
};

export type Grant = {
  id: string; identityId: string; identityName: string; username: string; entitlementId: string; entitlementName: string;
  entitlementValue: string; risk: Risk; appId: string; appName: string; source: "BIRTHRIGHT" | "REQUEST" | "MANUAL" | "SCIM";
  ruleId: string | null; requestId: string | null; grantedAt: string; expiresAt: string | null; lastUsedAt: string | null;
  revokedAt: string | null; revokedReason: string | null;
};

export type Risk = "LOW" | "MEDIUM" | "HIGH";

export type Application = {
  id: string; name: string; description: string | null; ownerId: string | null; ownerName: string | null; clientId: string | null;
  launchUrl: string | null; sensitivity: "NORMAL" | "HIGH"; scimBaseUrl: string | null; provisioning: boolean; hasScimToken: boolean; assigned: number;
};

export type Entitlement = {
  id: string; appId: string; appName: string; value: string; name: string; description: string | null; risk: Risk;
  requestable: boolean; approval: "NONE" | "MANAGER" | "MANAGER_AND_OWNER"; maxDays: number | null; holders: number;
};

export type Approval = { step: number; kind: string; approverId: string; approverName: string; decision: string | null; comment: string | null; decidedAt: string | null };
export type AccessRequest = {
  id: string; requesterId: string; requesterName: string; beneficiaryId: string; beneficiaryName: string; beneficiaryUsername: string;
  entitlementId: string; entitlementName: string; appName: string; risk: Risk; justification: string; durationDays: number | null;
  status: "PENDING" | "APPROVED" | "DENIED" | "CANCELLED" | "FAILED"; sodWarning: string | null; createdAt: string; decidedAt: string | null;
  approvals: Approval[];
};

export type Campaign = {
  id: string; name: string; reviewer: "MANAGER" | "APP_OWNER"; appId: string | null; appName: string | null; status: "ACTIVE" | "COMPLETED";
  dueAt: string; revokeOnClose: boolean; createdAt: string; completedAt: string | null; items: number; decided: number; revoked: number;
};
export type ReviewItem = {
  id: string; campaignId: string; campaignName: string; grantId: string; identityId: string; identityName: string; username: string;
  department: string | null; identityStatus: string; appName: string; entitlementName: string; risk: Risk; source: string; grantedAt: string;
  lastUsedAt: string | null; reviewerId: string; reviewerName: string; recommendation: "KEEP" | "REVOKE"; reasons: string[];
  decision: "KEEP" | "REVOKE" | null; comment: string | null; decidedAt: string | null;
};

export type PolicyResult = { id: string; name: string; state: string; matched: boolean; control: string; enforced: boolean; why: string };
export type SignIn = {
  id: number; identityId: string | null; username: string; displayName: string | null; clientId: string | null; appName: string | null;
  ip: string | null; userAgent: string | null; result: string; reason: string | null; risk: Risk | null; policies: PolicyResult[]; at: string;
  method: "PASSWORD" | "PASSKEY" | "FEDERATED" | "SSO" | null;
};
export type Page<T> = { items: T[]; page: number; size: number; totalItems: number };
