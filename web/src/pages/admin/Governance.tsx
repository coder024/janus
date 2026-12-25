import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { Plus } from "lucide-react";
import { ApiError, get, post, type AccessRequest, type Application, type Campaign, type Entitlement } from "../../lib/api";
import { useLoad } from "../../lib/useLoad";
import { date, plural } from "../../lib/format";
import { useSession } from "../../lib/session";
import { Empty, ErrorNote, Loading, Modal, PageHeader, RequestStatus, RiskTag, Section, Tag } from "../../components/ui";

type Sod = { policies: { id: string; name: string; description: string; nameA: string; nameB: string; enforcement: "BLOCK" | "WARN"; violations: number }[];
  violations: { policyId: string; policyName: string; identityId: string; identityName: string; username: string; entitlementA: string; entitlementB: string }[] };

const tabs = [["requests", "Requests"], ["campaigns", "Access reviews"], ["sod", "Separation of duties"]] as const;

export function Governance() {
  const [params, setParams] = useSearchParams();
  const tab = params.get("tab") ?? "requests";
  return (
    <>
      <PageHeader title="Governance" intro="Who asked for what and who approved it, periodic reviews that confirm access is still needed, and the combinations of access nobody should hold." />
      <div role="tablist" className="mb-5 flex gap-1 border-b border-rule">
        {tabs.map(([k, label]) => (
          <button key={k} role="tab" aria-selected={tab === k} onClick={() => setParams({ tab: k })}
                  className={`-mb-px border-b-2 px-3 py-2 text-sm font-semibold ${tab === k ? "border-verdigris text-ink" : "border-transparent text-ink-soft hover:text-ink"}`}>{label}</button>
        ))}
      </div>
      {tab === "requests" && <RequestsTab />}
      {tab === "campaigns" && <CampaignsTab />}
      {tab === "sod" && <SodTab />}
    </>
  );
}

function RequestsTab() {
  const [status, setStatus] = useState("");
  const { data, error } = useLoad(() => get<AccessRequest[]>(`/api/admin/requests?status=${status}`), [status]);
  return (
    <Section title="Access requests" aside={
      <select aria-label="Status" className="h-8 rounded-md border border-rule px-2 text-sm" value={status} onChange={(e) => setStatus(e.target.value)}>
        <option value="">All</option><option value="PENDING">Waiting</option><option value="APPROVED">Approved</option><option value="DENIED">Denied</option><option value="CANCELLED">Cancelled</option></select>}>
      <ErrorNote message={error} />
      {!data ? <Loading /> : data.length === 0 ? <Empty title="No requests" /> : (
        <div className="overflow-x-auto"><table className="table">
          <thead><tr><th>For</th><th>Access</th><th>Reason</th><th>Approvals</th><th>Status</th><th>Asked</th></tr></thead>
          <tbody>{data.map((r) => (
            <tr key={r.id}>
              <td><Link to={`/admin/identities/${r.beneficiaryId}`} className="font-medium hover:underline">{r.beneficiaryName}</Link>{r.requesterId !== r.beneficiaryId && <span className="block text-xs text-ink-faint">asked by {r.requesterName}</span>}</td>
              <td>{r.appName}: {r.entitlementName} <RiskTag risk={r.risk} />{r.durationDays && <span className="block text-xs text-ink-faint">{r.durationDays} days</span>}</td>
              <td className="max-w-xs text-ink-soft">{r.justification}{r.sodWarning && <span className="mt-1 block text-warn">{r.sodWarning}</span>}</td>
              <td className="text-sm">{r.approvals.length === 0 ? "None needed" : r.approvals.map((a) => <span key={a.step} className="block">{a.approverName}: {a.decision ? a.decision.toLowerCase() : "waiting"}</span>)}</td>
              <td><RequestStatus status={r.status} /></td><td className="whitespace-nowrap">{date(r.createdAt)}</td>
            </tr>
          ))}</tbody>
        </table></div>
      )}
    </Section>
  );
}

function CampaignsTab() {
  const { me } = useSession();
  const { data, error, reload } = useLoad(() => get<Campaign[]>("/api/admin/campaigns"));
  const [creating, setCreating] = useState(false);
  return (
    <Section title="Access reviews" aside={me?.consoleRole === "ADMIN" && <button className="btn btn-primary btn-sm" onClick={() => setCreating(true)}><Plus className="size-4" aria-hidden /> Start a review</button>}>
      <ErrorNote message={error} />
      {!data ? <Loading /> : data.length === 0 ? <Empty title="No reviews yet">A review asks managers or app owners to confirm each person still needs their access.</Empty> : (
        <ul className="divide-y divide-rule-soft">
          {data.map((c) => {
            const pct = c.items ? Math.round((c.decided / c.items) * 100) : 100;
            return (
              <li key={c.id}>
                <Link to={`/admin/campaigns/${c.id}`} className="grid gap-2 px-4 py-3.5 hover:bg-[#f6f8f9] md:grid-cols-[minmax(0,1fr)_14rem_auto] md:items-center">
                  <div><p className="font-semibold">{c.name}</p>
                    <p className="text-sm text-ink-soft">{c.appName ?? "All applications"} · reviewed by {c.reviewer === "MANAGER" ? "managers" : "application owners"} · {c.status === "ACTIVE" ? `due ${date(c.dueAt)}` : `closed ${date(c.completedAt)}`}</p></div>
                  <div>
                    <div className="h-2 overflow-hidden rounded-full bg-rule-soft" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-label={`${pct}% decided`}>
                      <div className="h-full rounded-full bg-verdigris" style={{ width: `${pct}%` }} /></div>
                    <p className="mt-1 text-xs text-ink-soft">{c.decided} of {plural(c.items, "item")} decided · {c.revoked} removed</p>
                  </div>
                  {c.status === "ACTIVE" ? <Tag tone="info">Running</Tag> : <Tag tone="muted">Closed</Tag>}
                </Link>
              </li>
            );
          })}
        </ul>
      )}
      {creating && <NewCampaign onClose={() => setCreating(false)} onDone={() => { setCreating(false); reload(); }} />}
    </Section>
  );
}

function NewCampaign({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const apps = useLoad(() => get<Application[]>("/api/admin/applications"));
  const [f, setF] = useState({ name: "", reviewer: "MANAGER", appId: "", dueInDays: 14, revokeOnClose: true });
  const [error, setError] = useState<string | null>(null);
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    try { await post("/api/admin/campaigns", { ...f, appId: f.appId || null }); onDone(); }
    catch (err) { setError(err instanceof ApiError ? err.problem.detail : "Couldn't start it."); }
  }
  return (
    <Modal open title="Start an access review" onClose={onClose}>
      <form onSubmit={submit} className="grid gap-3.5">
        <label className="field">Name<input required placeholder="Q1 2027 manager review" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></label>
        <label className="field">Application<select value={f.appId} onChange={(e) => setF({ ...f, appId: e.target.value })}><option value="">All applications</option>{apps.data?.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select></label>
        <label className="field">Reviewed by<select value={f.reviewer} onChange={(e) => setF({ ...f, reviewer: e.target.value })}><option value="MANAGER">Each person's manager</option><option value="APP_OWNER">The application owner</option></select></label>
        <label className="field">Due in (days)<input type="number" min={1} max={90} value={f.dueInDays} onChange={(e) => setF({ ...f, dueInDays: Number(e.target.value) })} /></label>
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={f.revokeOnClose} onChange={(e) => setF({ ...f, revokeOnClose: e.target.checked })} /> Remove access nobody reviewed when the review closes</label>
        <p className="text-sm text-ink-soft">Nobody reviews their own access: those items go to the other reviewer, or to you.</p>
        <ErrorNote message={error} />
        <div className="flex justify-end gap-2"><button type="button" className="btn btn-quiet" onClick={onClose}>Cancel</button><button className="btn btn-primary">Start review</button></div>
      </form>
    </Modal>
  );
}

function SodTab() {
  const { me } = useSession();
  const { data, error, reload } = useLoad(() => get<Sod>("/api/admin/sod"));
  const [creating, setCreating] = useState(false);
  return (
    <div className="grid gap-6">
      <Section title="Policies" aside={me?.consoleRole === "ADMIN" && <button className="btn btn-primary btn-sm" onClick={() => setCreating(true)}><Plus className="size-4" aria-hidden /> New policy</button>}>
        <ErrorNote message={error} />
        {!data ? <Loading /> : (
          <ul className="divide-y divide-rule-soft">{data.policies.map((p) => (
            <li key={p.id} className="grid gap-1 px-4 py-3.5 md:grid-cols-[minmax(0,1fr)_auto_auto] md:items-center md:gap-4">
              <div><p className="font-semibold">{p.name}</p><p className="text-sm text-ink-soft">{p.nameA} <span className="text-ink-faint">with</span> {p.nameB}</p></div>
              {p.enforcement === "BLOCK" ? <Tag tone="bad">Blocks</Tag> : <Tag tone="warn">Warns</Tag>}
              <span className={`text-sm ${p.violations ? "font-semibold text-bad" : "text-ink-faint"}`}>{plural(p.violations, "conflict")}</span>
            </li>
          ))}</ul>
        )}
      </Section>
      {data && (
        <Section title="People holding both sides">
          {data.violations.length === 0 ? <Empty title="No conflicts" /> : (
            <table className="table"><thead><tr><th>Person</th><th>Policy</th><th>Holds</th></tr></thead>
              <tbody>{data.violations.map((v, i) => (
                <tr key={i}><td><Link className="font-medium hover:underline" to={`/admin/identities/${v.identityId}`}>{v.identityName}</Link></td><td>{v.policyName}</td><td>{v.entitlementA} and {v.entitlementB}</td></tr>
              ))}</tbody></table>
          )}
        </Section>
      )}
      {creating && <NewSod onClose={() => setCreating(false)} onDone={() => { setCreating(false); reload(); }} />}
    </div>
  );
}

function NewSod({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const ents = useLoad(() => get<Entitlement[]>("/api/admin/entitlements"));
  const [f, setF] = useState({ name: "", description: "", entitlementA: "", entitlementB: "", enforcement: "BLOCK" });
  const [error, setError] = useState<string | null>(null);
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    try { await post("/api/admin/sod", f); onDone(); } catch (err) { setError(err instanceof ApiError ? err.problem.detail : "Couldn't save."); }
  }
  const opts = ents.data?.map((x) => <option key={x.id} value={x.id}>{x.appName}: {x.name}</option>);
  return (
    <Modal open title="New separation-of-duties policy" onClose={onClose}>
      <form onSubmit={submit} className="grid gap-3.5">
        <label className="field">Name<input required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></label>
        <label className="field">One person may not hold<select required value={f.entitlementA} onChange={(e) => setF({ ...f, entitlementA: e.target.value })}><option value="">Choose</option>{opts}</select></label>
        <label className="field">together with<select required value={f.entitlementB} onChange={(e) => setF({ ...f, entitlementB: e.target.value })}><option value="">Choose</option>{opts}</select></label>
        <label className="field">When someone asks for both<select value={f.enforcement} onChange={(e) => setF({ ...f, enforcement: e.target.value })}><option value="BLOCK">Refuse the request</option><option value="WARN">Warn the approvers</option></select></label>
        <ErrorNote message={error} />
        <div className="flex justify-end gap-2"><button type="button" className="btn btn-quiet" onClick={onClose}>Cancel</button><button className="btn btn-primary">Save</button></div>
      </form>
    </Modal>
  );
}

