import { useState } from "react";
import { Link, useParams } from "react-router";
import { initials } from "../../components/AppShell";
import { ApiError, del, get, post, patch, type Passkey, type Entitlement, type Grant, type Identity, type SignIn } from "../../lib/api";
import { useLoad } from "../../lib/useLoad";
import { ago, date, dateTime } from "../../lib/format";
import { useSession } from "../../lib/session";
import { Breadcrumbs, Copyable, ErrorNote, IdentityStatus, Loading, Modal, Notice, RiskTag, Section, SignInResult, SourceLabel, Tag } from "../../components/ui";

type Detail = {
  identity: Identity; managerName: string | null; directReports: { id: string; displayName: string; title: string }[]; groups: string[];
  access: Grant[]; removedAccess: Grant[]; recentSignIns: SignIn[]; appAccounts: { app: string; remoteId: string; active: boolean; syncedAt: string }[];
};

export function IdentityDetail() {
  const { id } = useParams();
  const { me } = useSession();
  const admin = me?.consoleRole === "ADMIN";
  const { data, error, reload } = useLoad(() => get<Detail>(`/api/admin/identities/${id}`), [id]);
  const [msg, setMsg] = useState<{ tone: "ok" | "warn"; text: string; link?: string } | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [assigning, setAssigning] = useState(false);
  const [editing, setEditing] = useState(false);

  if (error) return <ErrorNote message={error} />;
  if (!data) return <Loading />;
  const p = data.identity;

  async function act(path: string, body: unknown, ok: (r: any) => string, confirmText?: string) {
    if (confirmText && !window.confirm(confirmText)) return;
    setActionError(null); setMsg(null);
    try {
      const r = await post<any>(`/api/admin/identities/${p.id}/${path}`, body);
      setMsg({ tone: "ok", text: ok(r), link: r?.link });
      reload();
    } catch (e) { setActionError(e instanceof ApiError ? e.problem.detail : "That didn't work."); }
  }

  return (
    <>
      <Breadcrumbs items={[{ to: "/admin/identities", label: "People" }]} />
      <header className="mb-6 flex flex-wrap items-start justify-between gap-4">
        <div className="flex items-center gap-3.5">
          <span aria-hidden className="inline-flex size-12 items-center justify-center rounded-full bg-[#dfe9e7] text-base font-semibold text-verdigris-deep">{initials(p.displayName)}</span>
          <div>
            <div className="flex flex-wrap items-center gap-2.5"><h1 className="text-[1.5rem] font-semibold leading-tight tracking-[-0.018em]">{p.displayName}</h1><IdentityStatus status={p.status} /></div>
            <p className="mt-0.5 text-ink-soft">{[p.username, [p.title, p.department].filter(Boolean).join(", "), p.consoleRole !== "USER" ? `Janus ${p.consoleRole.toLowerCase()}` : null].filter(Boolean).join("  |  ")}</p>
          </div>
        </div>
        {admin && p.status !== "TERMINATED" && (
          <div className="flex flex-wrap gap-2">
            <button className="btn btn-quiet btn-sm" onClick={() => setEditing(true)}>Edit details</button>
            <button className="btn btn-quiet btn-sm" onClick={() => act("activation-link", {}, (r) => r.emailedTo ? `We emailed ${r.emailedTo} a new activation link. It works once and expires in 7 days.` : "New activation link. Send it to them; it works once and expires in 7 days.")}>Activation link</button>
            <button className="btn btn-quiet btn-sm" onClick={() => act("sign-out", {}, () => "Every session and token has ended. They'll need to sign in again.", "Sign this person out of every app now?")}>Sign out everywhere</button>
            {p.mfaEnrolled && <button className="btn btn-quiet btn-sm" onClick={() => act("reset-mfa", {}, () => "Authenticator removed. They'll set up a new one at their next sign-in.", "Remove their authenticator? Do this only after confirming who's asking.")}>Reset MFA</button>}
            {p.status === "ACTIVE" && <button className="btn btn-quiet btn-sm" onClick={() => act("suspend", { reason: window.prompt("Reason for suspending (shown in the audit trail)") ?? "" }, () => "Suspended. Sessions ended; access stays assigned but can't be used.")}>Suspend</button>}
            {p.status === "SUSPENDED" && <button className="btn btn-quiet btn-sm" onClick={() => act("resume", {}, () => "Active again.")}>Resume</button>}
            <button className="btn btn-danger btn-sm" onClick={() => act("offboard", { reason: "Offboarded by an administrator" },
              (r) => `Offboarded: ${r.grantsRevoked} grants removed, ${r.requestsCancelled} requests cancelled, ${r.approvalsReassigned} approvals moved to their manager.`,
              `Offboard ${p.displayName}? This ends every session, removes all access and deprovisions their app accounts. It can't be undone.`)}>Offboard</button>
          </div>
        )}
      </header>
      {msg && <div className="mb-4 grid gap-2"><Notice tone={msg.tone}>{msg.text}</Notice>{msg.link && <Copyable value={msg.link} label="activation link" />}</div>}
      {actionError && <div className="mb-4"><ErrorNote message={actionError} /></div>}

      <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_20rem]">
        <div className="grid gap-6">
          <Section title="Access" aside={admin && p.status !== "TERMINATED" && <button className="btn btn-quiet btn-sm" onClick={() => setAssigning(true)}>Assign access</button>}>
            {data.access.length === 0 ? <p className="px-4 py-5 text-ink-soft">No access.</p> : (
              <div className="overflow-x-auto"><table className="table">
                <thead><tr><th>Application</th><th>Access</th><th>Risk</th><th>Source</th><th>Last used</th><th>Ends</th>{admin && <th />}</tr></thead>
                <tbody>{data.access.map((g) => (
                  <tr key={g.id}>
                    <td className="font-medium">{g.appName}</td><td>{g.entitlementName}<code className="mono block text-xs text-ink-faint">{g.entitlementValue}</code></td>
                    <td><RiskTag risk={g.risk} /></td><td><SourceLabel source={g.source} /><span className="block text-xs text-ink-faint">{date(g.grantedAt)}</span></td>
                    <td>{ago(g.lastUsedAt)}</td><td>{g.expiresAt ? date(g.expiresAt) : "-"}</td>
                    {admin && <td className="r"><RevokeButton grant={g} identityId={p.id} onDone={reload} /></td>}
                  </tr>))}</tbody>
              </table></div>
            )}
          </Section>
          <Section title="Recent sign-ins">
            {data.recentSignIns.length === 0 ? <p className="px-4 py-5 text-ink-soft">No sign-ins yet.</p> : (
              <div className="overflow-x-auto"><table className="table">
                <thead><tr><th>When</th><th>Application</th><th>Result</th><th>Risk</th><th>IP address</th></tr></thead>
                <tbody>{data.recentSignIns.map((s) => (
                  <tr key={s.id}><td className="whitespace-nowrap">{dateTime(s.at)}</td><td>{s.appName ?? "Janus"}</td><td><SignInResult result={s.result} /><span className="block text-xs text-ink-faint">{s.reason}</span></td>
                    <td><RiskTag risk={s.risk} /></td><td className="mono">{s.ip}</td></tr>))}</tbody>
              </table></div>
            )}
          </Section>
          {data.removedAccess.length > 0 && (
            <Section title="Removed access">
              <table className="table"><thead><tr><th>Access</th><th>Removed</th><th>Why</th></tr></thead>
                <tbody>{data.removedAccess.map((g) => <tr key={g.id}><td>{g.appName}: {g.entitlementName}</td><td>{date(g.revokedAt)}</td><td className="text-ink-soft">{g.revokedReason}</td></tr>)}</tbody></table>
            </Section>
          )}
        </div>
        <div className="grid content-start gap-6">
          <Section title="Details">
            <dl className="grid gap-3 px-4 py-4 text-sm">
              {([["Employee id", p.employeeId], ["Manager", data.managerName], ["Location", p.location], ["Type", p.employeeType.toLowerCase()],
                ["Source", { HR: "HR system", SCIM: "SCIM", MANUAL: "Added in Janus" }[p.source] ?? p.source], ["Start date", p.startDate && date(p.startDate)],
                ["End date", p.endDate && date(p.endDate)], ["MFA", p.mfaEnrolled ? "Authenticator app" : "Not set up"], ["Password", p.hasPassword ? "Set" : "Not set yet"],
                ["Last sign-in", ago(p.lastLoginAt)], ["Created", date(p.createdAt)]] as [string, string | null][]).map(([k, v]) => (
                <div key={k} className="grid grid-cols-[7rem_1fr] gap-2"><dt className="text-ink-soft">{k}</dt><dd>{v || "-"}</dd></div>
              ))}
            </dl>
            {admin && p.status !== "TERMINATED" && <ConsoleRole identity={p} onDone={reload} />}
          </Section>
          <SignInMethods identity={p} admin={!!admin} />
          <Section title="Groups">
            <div className="flex flex-wrap gap-2 px-4 py-3">{data.groups.length ? data.groups.map((g) => <Tag key={g} tone="muted">{g}</Tag>) : <span className="text-sm text-ink-soft">None</span>}</div>
          </Section>
          {data.directReports.length > 0 && (
            <Section title={`Direct reports (${data.directReports.length})`}>
              <ul className="px-4 py-3 text-sm">{data.directReports.map((r) => <li key={r.id} className="py-1"><Link to={`/admin/identities/${r.id}`} className="font-medium hover:underline">{r.displayName}</Link> <span className="text-ink-faint">{r.title}</span></li>)}</ul>
            </Section>
          )}
          {data.appAccounts.length > 0 && (
            <Section title="Provisioned accounts">
              <ul className="px-4 py-3 text-sm">{data.appAccounts.map((a) => <li key={a.app} className="flex justify-between py-1"><span>{a.app}</span>{a.active ? <Tag tone="ok">Active</Tag> : <Tag tone="muted">Deactivated</Tag>}</li>)}</ul>
            </Section>
          )}
        </div>
      </div>
      <AssignAccess open={assigning} identityId={p.id} held={data.access.map((g) => g.entitlementId)} onClose={() => setAssigning(false)} onDone={reload} />
      <EditDetails open={editing} identity={p} onClose={() => setEditing(false)} onDone={(text) => { setMsg({ tone: "ok", text }); reload(); }} />
    </>
  );
}

function RevokeButton({ grant, identityId, onDone }: { grant: Grant; identityId: string; onDone: () => void }) {
  async function revoke() {
    const reason = window.prompt(`Remove ${grant.entitlementName} in ${grant.appName}? Reason (for the audit trail):`);
    if (reason === null) return;
    await post(`/api/admin/identities/${identityId}/access/${grant.id}/revoke`, { reason: reason || "Removed by an administrator" });
    onDone();
  }
  return <button className="text-sm font-semibold text-bad hover:underline" onClick={revoke}>Remove</button>;
}

function ConsoleRole({ identity, onDone }: { identity: Identity; onDone: () => void }) {
  const [error, setError] = useState<string | null>(null);
  async function change(role: string) {
    setError(null);
    try { await post(`/api/admin/identities/${identity.id}/console-role`, { role }); onDone(); }
    catch (e) { setError(e instanceof ApiError ? e.problem.detail : "Couldn't change the role."); }
  }
  return (
    <div className="border-t border-rule-soft px-4 py-3">
      <label className="field">Janus console role
        <select value={identity.consoleRole} onChange={(e) => change(e.target.value)}>
          <option value="USER">User: My Access only</option><option value="AUDITOR">Auditor: read-only administration</option><option value="ADMIN">Administrator</option>
        </select>
      </label>
      <ErrorNote message={error} />
    </div>
  );
}

function AssignAccess({ open, identityId, held, onClose, onDone }: { open: boolean; identityId: string; held: string[]; onClose: () => void; onDone: () => void }) {
  const ents = useLoad(() => (open ? get<Entitlement[]>("/api/admin/entitlements") : Promise.resolve([])), [open]);
  const [entId, setEntId] = useState("");
  const [expires, setExpires] = useState("");
  const [override, setOverride] = useState(false);
  const [reason, setReason] = useState("");
  const [error, setError] = useState<{ code: string; detail: string } | null>(null);
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await post(`/api/admin/identities/${identityId}/access`, { entitlementId: entId, expiresAt: expires ? new Date(expires + "T23:59:59").toISOString() : null, overrideSod: override, reason });
      setEntId(""); setExpires(""); setOverride(false); setReason("");
      onDone(); onClose();
    } catch (err) { setError(err instanceof ApiError ? { code: err.problem.code, detail: err.problem.detail } : { code: "", detail: "Couldn't assign." }); }
  }
  return (
    <Modal open={open} title="Assign access" onClose={onClose}>
      <form onSubmit={submit} className="grid gap-3.5">
        <p className="text-sm text-ink-soft">Assigned access skips approvals and is recorded with your name. Prefer requests for anything that isn't urgent.</p>
        <label className="field">Access
          <select required value={entId} onChange={(e) => setEntId(e.target.value)}>
            <option value="">Choose</option>
            {ents.data?.filter((x) => !held.includes(x.id)).map((x) => <option key={x.id} value={x.id}>{x.appName}: {x.name} ({x.risk.toLowerCase()} risk)</option>)}
          </select>
        </label>
        <label className="field">Ends on <span className="hint">(optional)</span><input type="date" value={expires} onChange={(e) => setExpires(e.target.value)} /></label>
        {error?.code === "SOD_CONFLICT" && (
          <div className="grid gap-2 rounded-md border border-[#ecc8c4] bg-[#fdf3f2] px-3 py-2.5 text-sm">
            <p className="text-bad">{error.detail}</p>
            <label className="flex items-center gap-2"><input type="checkbox" checked={override} onChange={(e) => setOverride(e.target.checked)} /> Override this policy (recorded in the audit trail)</label>
            {override && <label className="field">Reason<input required value={reason} onChange={(e) => setReason(e.target.value)} /></label>}
          </div>
        )}
        {error && error.code !== "SOD_CONFLICT" && <ErrorNote message={error.detail} />}
        <div className="flex justify-end gap-2"><button type="button" className="btn btn-quiet" onClick={onClose}>Cancel</button><button className="btn btn-primary">Assign</button></div>
      </form>
    </Modal>
  );
}

function EditDetails({ open, identity, onClose, onDone }: { open: boolean; identity: Identity; onClose: () => void; onDone: (text: string) => void }) {
  const [f, setF] = useState({ department: identity.department ?? "", title: identity.title ?? "", location: identity.location ?? "", endDate: identity.endDate ?? "" });
  const [error, setError] = useState<string | null>(null);
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    try {
      const r = await patch<{ changed: string[] }>(`/api/admin/identities/${identity.id}`, { ...f, endDate: f.endDate || null });
      onClose();
      onDone(r.changed.length ? `Updated ${r.changed.join(", ")}. Birthright access has been re-checked.` : "Nothing changed.");
    } catch (err) { setError(err instanceof ApiError ? err.problem.detail : "Couldn't save."); }
  }
  return (
    <Modal open={open} title="Edit details" onClose={onClose}>
      <form onSubmit={submit} className="grid gap-3.5">
        <Notice>Changing department, title, location or type is a move: birthright rules run again, adding the new role's access and removing what the old role gave.</Notice>
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="field">Department<input value={f.department} onChange={(e) => setF({ ...f, department: e.target.value })} /></label>
          <label className="field">Job title<input value={f.title} onChange={(e) => setF({ ...f, title: e.target.value })} /></label>
          <label className="field">Location<input value={f.location} onChange={(e) => setF({ ...f, location: e.target.value })} /></label>
          <label className="field">End date<input type="date" value={f.endDate} onChange={(e) => setF({ ...f, endDate: e.target.value })} /></label>
        </div>
        <ErrorNote message={error} />
        <div className="flex justify-end gap-2"><button type="button" className="btn btn-quiet" onClick={onClose}>Cancel</button><button className="btn btn-primary">Save</button></div>
      </form>
    </Modal>
  );
}

function SignInMethods({ identity, admin }: { identity: Identity; admin: boolean }) {
  const keys = useLoad(() => get<Passkey[]>(`/api/admin/identities/${identity.id}/passkeys`), [identity.id]);
  async function remove(k: Passkey) {
    if (!confirm(`Remove ${identity.displayName}'s passkey "${k.name}"? Do this when a device is lost or stolen.`)) return;
    await del(`/api/admin/identities/${identity.id}/passkeys/${encodeURIComponent(k.id)}`);
    keys.reload();
  }
  return (
    <Section title="Sign-in methods">
      <ul className="divide-y divide-rule-soft px-4 py-1 text-sm">
        <li className="flex justify-between py-2"><span>Password</span><span className="text-ink-soft">{identity.hasPassword ? "Set" : "Not set yet"}</span></li>
        <li className="flex justify-between py-2"><span>Authenticator app</span><span className="text-ink-soft">{identity.mfaEnrolled ? "Set up" : "None"}</span></li>
        {keys.data?.map((k) => (
          <li key={k.id} className="flex items-center justify-between gap-2 py-2">
            <span>Passkey<span className="block text-xs text-ink-faint">{k.name === "Passkey" ? "" : `${k.name}, `}{k.lastUsedAt ? `last used ${ago(k.lastUsedAt)}` : "not used yet"}</span></span>
            {admin && <button className="btn btn-quiet btn-sm" onClick={() => remove(k)}>Remove</button>}
          </li>
        ))}
        {keys.data && keys.data.length === 0 && <li className="flex justify-between py-2"><span>Passkeys</span><span className="text-ink-soft">None</span></li>}
      </ul>
    </Section>
  );
}
