import { Avatar } from "../../components/AppShell";
import { useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { Plus, Search } from "lucide-react";
import { ApiError, get, post, type Identity, type Page } from "../../lib/api";
import { useLoad } from "../../lib/useLoad";
import { ago } from "../../lib/format";
import { useSession } from "../../lib/session";
import { Copyable, Empty, ErrorNote, IdentityStatus, Loading, Modal, Notice, PageHeader, Pager, Tag } from "../../components/ui";

type Row = { id: string; username: string; displayName: string; department: string | null; title: string | null; status: string;
  employeeType: string; consoleRole: string; source: string; managerName: string | null; mfaEnrolled: boolean; lastLoginAt: string | null; access: number };

const reports: Record<string, { title: string; path: string; intro: string }> = {
  dormant: { title: "Dormant accounts", path: "/api/admin/reports/dormant", intro: "Active people who haven't signed in for 90 days, or never in the 30 days since their account was made. Offboard them or remove their access." },
  mfa: { title: "People without MFA", path: "/api/admin/reports/mfa", intro: "Active people who haven't set up an authenticator app. Administrators are listed first." },
  "no-manager": { title: "People without a manager", path: "/api/admin/reports/without-manager", intro: "Nobody can approve their requests or review their access as a manager. Fix it in the HR system or here." },
};

export function Identities() {
  const [params, setParams] = useSearchParams();
  const filter = params.get("filter");
  if (filter && reports[filter]) return <Report kind={filter} onClear={() => setParams({})} />;
  return <Directory />;
}

function Directory() {
  const [q, setQ] = useState("");
  const [status, setStatus] = useState("");
  const [page, setPage] = useState(0);
  const [adding, setAdding] = useState(false);
  const { me } = useSession();
  const navigate = useNavigate();
  const { data, error } = useLoad(() => get<Page<Row>>(`/api/admin/identities?q=${encodeURIComponent(q)}&status=${status}&page=${page}&size=25`), [q, status, page]);
  return (
    <>
      <PageHeader title="People" intro="Everyone with a Janus identity: employees, contractors and service accounts, from HR, SCIM or added here."
                  actions={me?.consoleRole === "ADMIN" && <button className="btn btn-primary" onClick={() => setAdding(true)}><Plus className="size-4" aria-hidden /> Add person</button>} />
      <div className="mb-4 flex flex-wrap gap-3">
        <label className="relative min-w-64 flex-1">
          <span className="sr-only">Search people</span>
          <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-ink-faint" aria-hidden />
          <input className="h-[2.375rem] w-full rounded-md border border-rule bg-sheet pl-9 pr-3" placeholder="Search by name, email or employee id"
                 value={q} onChange={(e) => { setQ(e.target.value); setPage(0); }} />
        </label>
        <select aria-label="Status" className="h-[2.375rem] rounded-md border border-rule bg-sheet px-3" value={status} onChange={(e) => { setStatus(e.target.value); setPage(0); }}>
          <option value="">Any status</option><option value="ACTIVE">Active</option><option value="STAGED">Starts soon</option>
          <option value="SUSPENDED">Suspended</option><option value="TERMINATED">Left</option>
        </select>
      </div>
      <ErrorNote message={error} />
      <section className="sheet overflow-hidden">
        {!data ? <Loading /> : data.items.length === 0 ? <Empty title="No one matches" /> : (
          <div className="overflow-x-auto"><table className="table">
            <thead><tr><th>Name</th><th>Department</th><th>Manager</th><th>Status</th><th>MFA</th><th className="r">Access</th><th>Last sign-in</th></tr></thead>
            <tbody>{data.items.map((r) => (
              <tr key={r.id} className="link" onClick={() => navigate(`/admin/identities/${r.id}`)}>
                <td><div className="flex items-center gap-2.5"><Avatar name={r.displayName} size="sm" /><div className="min-w-0"><Link to={`/admin/identities/${r.id}`} className="font-semibold hover:underline" onClick={(e) => e.stopPropagation()}>{r.displayName}</Link>
                  <span className="block text-xs text-ink-faint">{r.username}{r.employeeType === "CONTRACTOR" && ", contractor"}</span></div>
                  {r.consoleRole !== "USER" && <span className="ml-auto self-start rounded border border-rule px-1.5 text-[0.68rem] font-semibold text-ink-soft">{r.consoleRole === "ADMIN" ? "Admin" : "Auditor"}</span>}</div></td>
                <td>{r.department ?? "-"}<span className="block text-xs text-ink-faint">{r.title}</span></td>
                <td>{r.managerName ?? <span className="text-ink-faint">-</span>}</td>
                <td><IdentityStatus status={r.status} /></td>
                <td>{r.mfaEnrolled ? <Tag tone="ok">On</Tag> : <Tag tone="muted">Off</Tag>}</td>
                <td className="r num">{r.access}</td>
                <td className="whitespace-nowrap">{ago(r.lastLoginAt)}</td>
              </tr>
            ))}</tbody>
          </table></div>
        )}
        {data && <Pager page={data.page} size={data.size} total={data.totalItems} onPage={setPage} />}
      </section>
      <AddPerson open={adding} onClose={() => setAdding(false)} />
    </>
  );
}

function Report({ kind, onClear }: { kind: string; onClear: () => void }) {
  const r = reports[kind];
  const { data, error } = useLoad(() => get<{ id: string; displayName: string; username: string; department?: string; lastLoginAt?: string | null; access?: number; consoleRole?: string }[]>(r.path), [kind]);
  return (
    <>
      <PageHeader title={r.title} intro={r.intro} actions={<button className="btn btn-quiet" onClick={onClear}>All people</button>} />
      <ErrorNote message={error} />
      <section className="sheet">
        {!data ? <Loading /> : data.length === 0 ? <Empty title="Nobody here" /> : (
          <table className="table"><thead><tr><th>Name</th><th>Department</th>{kind === "dormant" && <><th>Last sign-in</th><th className="r">Access</th></>}{kind === "mfa" && <th>Console role</th>}</tr></thead>
            <tbody>{data.map((p) => (
              <tr key={p.id}><td><Link className="font-semibold hover:underline" to={`/admin/identities/${p.id}`}>{p.displayName}</Link><span className="block text-xs text-ink-faint">{p.username}</span></td>
                <td>{p.department ?? "-"}</td>
                {kind === "dormant" && <><td>{ago(p.lastLoginAt ?? null)}</td><td className="r num">{p.access}</td></>}
                {kind === "mfa" && <td>{p.consoleRole === "ADMIN" ? <Tag tone="bad">Administrator</Tag> : p.consoleRole?.toLowerCase()}</td>}
              </tr>))}</tbody></table>
        )}
      </section>
    </>
  );
}

function AddPerson({ open, onClose }: { open: boolean; onClose: () => void }) {
  const empty = { username: "", givenName: "", familyName: "", department: "", title: "", location: "", employeeType: "EMPLOYEE", startDate: "" };
  const [f, setF] = useState(empty);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<{ identity: Identity; activationLink: string; emailed: boolean } | null>(null);
  const set = (k: keyof typeof empty) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => setF({ ...f, [k]: e.target.value });
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    try { setDone(await post("/api/admin/identities", { ...f, startDate: f.startDate || null })); }
    catch (err) { setError(err instanceof ApiError ? err.problem.detail : "Couldn't add this person."); }
  }
  const close = () => { setF(empty); setDone(null); setError(null); onClose(); };
  return (
    <Modal open={open} title="Add a person" onClose={close}>
      {done ? (
        <div className="grid gap-3">
          <Notice tone="ok">{done.identity.displayName} was added{done.identity.status === "STAGED" ? " and will be activated on their start date" : ""}. Birthright rules have given them their role's access.</Notice>
          {done.emailed
            ? <p className="text-sm text-ink-soft">We emailed {done.identity.username} a link to set their password. It works once and expires in 7 days.</p>
            : <><p className="text-sm text-ink-soft">Send them this link to set their password. It works once and expires in 7 days.</p>
                <Copyable value={done.activationLink} label="activation link" /></>}
          <div className="mt-2 flex gap-2"><Link className="btn btn-primary" to={`/admin/identities/${done.identity.id}`} onClick={close}>Open profile</Link><button className="btn btn-quiet" onClick={close}>Done</button></div>
        </div>
      ) : (
        <form onSubmit={submit} className="grid gap-3.5">
          <p className="text-sm text-ink-soft">Most people should arrive from your HR system. Add someone here for exceptions, like a service account or an urgent contractor.</p>
          <label className="field">Work email<input type="email" required value={f.username} onChange={set("username")} /></label>
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="field">First name<input required value={f.givenName} onChange={set("givenName")} /></label>
            <label className="field">Last name<input required value={f.familyName} onChange={set("familyName")} /></label>
            <label className="field">Department<input value={f.department} onChange={set("department")} /></label>
            <label className="field">Job title<input value={f.title} onChange={set("title")} /></label>
            <label className="field">Type<select value={f.employeeType} onChange={set("employeeType")}><option value="EMPLOYEE">Employee</option><option value="CONTRACTOR">Contractor</option><option value="SERVICE">Service account</option></select></label>
            <label className="field">Start date<input type="date" value={f.startDate} onChange={set("startDate")} /><span className="hint">Leave empty to start now</span></label>
          </div>
          <ErrorNote message={error} />
          <div className="flex justify-end gap-2"><button type="button" className="btn btn-quiet" onClick={close}>Cancel</button><button className="btn btn-primary">Add person</button></div>
        </form>
      )}
    </Modal>
  );
}
