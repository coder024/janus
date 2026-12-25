import { useState } from "react";
import { Plus } from "lucide-react";
import { ApiError, del, get, post, put, type Application, type Page, type PolicyResult } from "../../lib/api";
import { useLoad } from "../../lib/useLoad";
import { useSession } from "../../lib/session";
import { ErrorNote, Loading, Modal, Notice, PageHeader, Section, Tag } from "../../components/ui";

type Conditions = { includeGroups: string[]; excludeGroups: string[]; consoleRoles: string[]; employeeTypes: string[]; apps: string; appIds: string[]; locations: string; riskLevels: string[] };
type Policy = { id: string; name: string; description: string | null; state: "ON" | "REPORT_ONLY" | "OFF"; conditions: Conditions; grantControl: "BLOCK" | "REQUIRE_MFA" };
type Group = { id: string; name: string };
type Location = { id: string; name: string; cidrs: string[]; trusted: boolean };

const appScope: Record<string, string> = { ALL: "All applications and the Janus console", CONSOLE: "The Janus console", HIGH_SENSITIVITY: "High-sensitivity applications", SELECTED: "Selected applications" };

function summary(c: Conditions, groups: Group[], apps: Application[]) {
  const name = (ids: string[], list: { id: string; name: string }[]) => ids.map((i) => list.find((x) => x.id === i)?.name ?? "?").join(", ");
  const who = [
    c.includeGroups.length ? `members of ${name(c.includeGroups, groups)}` : "everyone",
    c.consoleRoles.length ? `with console role ${c.consoleRoles.join(" or ").toLowerCase()}` : "",
    c.employeeTypes.length ? `who are ${c.employeeTypes.join(" or ").toLowerCase()}s` : "",
    c.excludeGroups.length ? `except ${name(c.excludeGroups, groups)}` : "",
  ].filter(Boolean).join(" ");
  const what = c.apps === "SELECTED" ? name(c.appIds, apps) : appScope[c.apps].charAt(0).toLowerCase() + appScope[c.apps].slice(1);
  const when = [c.locations === "UNTRUSTED" ? "from outside trusted locations" : "", c.riskLevels.length ? `at ${c.riskLevels.join(" or ").toLowerCase()} risk` : ""].filter(Boolean).join(", ");
  return `${who[0].toUpperCase()}${who.slice(1)}, signing in to ${what}${when ? `, ${when}` : ""}`;
}

export function Policies() {
  const { me } = useSession();
  const admin = me?.consoleRole === "ADMIN";
  const policies = useLoad(() => get<Policy[]>("/api/admin/policies"));
  const groups = useLoad(() => get<Group[]>("/api/admin/groups"));
  const apps = useLoad(() => get<Application[]>("/api/admin/applications"));
  const [editing, setEditing] = useState<Policy | "new" | null>(null);
  const stateTag = { ON: <Tag tone="ok">On</Tag>, REPORT_ONLY: <Tag tone="info">Report only</Tag>, OFF: <Tag tone="muted">Off</Tag> };

  return (
    <>
      <PageHeader title="Conditional Access" intro="Decide who may sign in to what, from where and at what risk. Every matching policy applies: a block wins, otherwise any MFA requirement applies. Report-only policies are evaluated and logged but never enforced."
                  actions={admin && <button className="btn btn-primary" onClick={() => setEditing("new")}><Plus className="size-4" aria-hidden /> New policy</button>} />
      <ErrorNote message={policies.error} />
      {!policies.data || !groups.data || !apps.data ? <Loading /> : (
        <ul className="grid gap-3">
          {policies.data.map((p) => (
            <li key={p.id} className="sheet grid gap-3 px-4 py-3.5 md:grid-cols-[minmax(0,1fr)_auto] md:items-center">
              <div>
                <div className="flex flex-wrap items-center gap-2"><p className="font-semibold">{p.name}</p>{stateTag[p.state]}</div>
                <p className="mt-1 text-sm text-ink-soft">{summary(p.conditions, groups.data!, apps.data!)}: <strong className="text-ink">{p.grantControl === "BLOCK" ? "block" : "require MFA"}</strong>.</p>
              </div>
              {admin && <button className="btn btn-quiet btn-sm" onClick={() => setEditing(p)}>Edit</button>}
            </li>
          ))}
        </ul>
      )}
      <div className="mt-6 grid gap-6 xl:grid-cols-2">
        <WhatIf apps={apps.data ?? []} />
        <Locations admin={!!admin} />
      </div>
      {editing && groups.data && apps.data && <PolicyEditor policy={editing === "new" ? null : editing} groups={groups.data} apps={apps.data}
        onClose={() => setEditing(null)} onSaved={() => { setEditing(null); policies.reload(); }} />}
    </>
  );
}

function PolicyEditor({ policy, groups, apps, onClose, onSaved }: { policy: Policy | null; groups: Group[]; apps: Application[]; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState(policy?.name ?? "");
  const [description, setDescription] = useState(policy?.description ?? "");
  const [state, setState] = useState<string>(policy?.state ?? "REPORT_ONLY");
  const [control, setControl] = useState<string>(policy?.grantControl ?? "REQUIRE_MFA");
  const [c, setC] = useState<Conditions>(policy?.conditions ?? { includeGroups: [], excludeGroups: [], consoleRoles: [], employeeTypes: [], apps: "ALL", appIds: [], locations: "ANY", riskLevels: [] });
  const [error, setError] = useState<string | null>(null);
  const toggle = (k: keyof Conditions, v: string) => setC({ ...c, [k]: (c[k] as string[]).includes(v) ? (c[k] as string[]).filter((x) => x !== v) : [...(c[k] as string[]), v] });

  async function save(e: React.FormEvent) {
    e.preventDefault();
    const body = { name, description, state, grantControl: control, conditions: c };
    try { policy ? await put(`/api/admin/policies/${policy.id}`, body) : await post("/api/admin/policies", body); onSaved(); }
    catch (err) { setError(err instanceof ApiError ? err.problem.detail : "Couldn't save."); }
  }
  async function remove() {
    if (!policy || !window.confirm(`Delete "${policy.name}"?`)) return;
    await del(`/api/admin/policies/${policy.id}`); onSaved();
  }
  const Check = ({ k, v, label }: { k: keyof Conditions; v: string; label: string }) => (
    <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={(c[k] as string[]).includes(v)} onChange={() => toggle(k, v)} /> {label}</label>
  );
  return (
    <Modal open wide title={policy ? "Edit policy" : "New policy"} onClose={onClose}>
      <form onSubmit={save} className="grid gap-4">
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="field">Name<input required value={name} onChange={(e) => setName(e.target.value)} /></label>
          <label className="field">Description<input value={description} onChange={(e) => setDescription(e.target.value)} /></label>
        </div>
        <fieldset className="grid gap-2"><legend className="text-sm font-semibold">Who</legend>
          <div className="grid gap-1 sm:grid-cols-2">
            <div><p className="text-xs font-semibold text-ink-soft">Only these groups (empty means everyone)</p>{groups.map((g) => <Check key={g.id} k="includeGroups" v={g.id} label={g.name} />)}</div>
            <div><p className="text-xs font-semibold text-ink-soft">Except these groups</p>{groups.map((g) => <Check key={g.id} k="excludeGroups" v={g.id} label={g.name} />)}</div>
            <div><p className="mt-2 text-xs font-semibold text-ink-soft">Console role</p><Check k="consoleRoles" v="ADMIN" label="Administrators" /><Check k="consoleRoles" v="AUDITOR" label="Auditors" /></div>
            <div><p className="mt-2 text-xs font-semibold text-ink-soft">Type</p><Check k="employeeTypes" v="EMPLOYEE" label="Employees" /><Check k="employeeTypes" v="CONTRACTOR" label="Contractors" /></div>
          </div>
        </fieldset>
        <fieldset className="grid gap-2"><legend className="text-sm font-semibold">Signing in to</legend>
          <select className="h-[2.375rem] rounded-md border border-rule px-2" value={c.apps} onChange={(e) => setC({ ...c, apps: e.target.value })}>
            {Object.entries(appScope).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
          {c.apps === "SELECTED" && <div className="grid gap-1 sm:grid-cols-2">{apps.map((a) => <Check key={a.id} k="appIds" v={a.id} label={a.name} />)}</div>}
        </fieldset>
        <fieldset className="grid gap-3 sm:grid-cols-2"><legend className="sr-only">Conditions</legend>
          <label className="field">From<select value={c.locations} onChange={(e) => setC({ ...c, locations: e.target.value })}>
            <option value="ANY">Anywhere</option><option value="UNTRUSTED">Outside trusted locations</option></select></label>
          <div><p className="text-xs font-semibold text-ink-soft">At sign-in risk (empty means any)</p><div className="mt-1 flex gap-4">{["LOW", "MEDIUM", "HIGH"].map((r) => <Check key={r} k="riskLevels" v={r} label={r.toLowerCase()} />)}</div></div>
        </fieldset>
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="field">Then<select value={control} onChange={(e) => setControl(e.target.value)}><option value="REQUIRE_MFA">Require MFA</option><option value="BLOCK">Block</option></select></label>
          <label className="field">State<select value={state} onChange={(e) => setState(e.target.value)}>
            <option value="REPORT_ONLY">Report only: log what would happen</option><option value="ON">On: enforce</option><option value="OFF">Off</option></select></label>
        </div>
        {control === "BLOCK" && state === "ON" && <Notice tone="warn">Exclude your break-glass group from blocking policies, so a mistake can't lock every administrator out.</Notice>}
        <ErrorNote message={error} />
        <div className="flex justify-between gap-2">
          {policy ? <button type="button" className="btn btn-danger" onClick={remove}>Delete</button> : <span />}
          <div className="flex gap-2"><button type="button" className="btn btn-quiet" onClick={onClose}>Cancel</button><button className="btn btn-primary">Save policy</button></div>
        </div>
      </form>
    </Modal>
  );
}

function WhatIf({ apps }: { apps: Application[] }) {
  const [q, setQ] = useState("");
  const people = useLoad(() => (q.length > 1 ? get<Page<{ id: string; displayName: string; username: string }>>(`/api/admin/identities?q=${encodeURIComponent(q)}&size=8`) : Promise.resolve(null)), [q]);
  const [who, setWho] = useState<{ id: string; displayName: string } | null>(null);
  const [appId, setAppId] = useState("");
  const [ip, setIp] = useState("203.0.113.24");
  const [risk, setRisk] = useState("LOW");
  const [result, setResult] = useState<{ decision: string; policies: PolicyResult[] } | null>(null);
  async function run(e: React.FormEvent) {
    e.preventDefault();
    if (!who) return;
    setResult(await post("/api/admin/policies/what-if", { identityId: who.id, appId: appId || null, ip, risk }));
  }
  const decision: Record<string, React.ReactNode> = { ALLOW: <Tag tone="ok">Allowed</Tag>, REQUIRE_MFA: <Tag tone="info">MFA required</Tag>, BLOCK: <Tag tone="bad">Blocked</Tag> };
  return (
    <Section title="What if">
      <form onSubmit={run} className="grid gap-3 px-4 py-4">
        <p className="text-sm text-ink-soft">Test a sign-in against every policy without signing anyone in.</p>
        {who ? <p className="text-sm">Person: <strong>{who.displayName}</strong> <button type="button" className="font-semibold text-verdigris" onClick={() => setWho(null)}>Change</button></p> : (
          <label className="field">Person<input placeholder="Search by name" value={q} onChange={(e) => setQ(e.target.value)} />
            {people.data && <ul className="rounded-md border border-rule">{people.data.items.map((p) => <li key={p.id}><button type="button" className="w-full px-3 py-1.5 text-left text-sm font-normal hover:bg-rule-soft" onClick={() => { setWho(p); setQ(""); }}>{p.displayName} <span className="text-ink-faint">{p.username}</span></button></li>)}</ul>}
          </label>
        )}
        <div className="grid gap-3 sm:grid-cols-3">
          <label className="field">Application<select value={appId} onChange={(e) => setAppId(e.target.value)}><option value="">Janus console</option>{apps.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select></label>
          <label className="field">IP address<input className="mono" value={ip} onChange={(e) => setIp(e.target.value)} /></label>
          <label className="field">Risk<select value={risk} onChange={(e) => setRisk(e.target.value)}><option>LOW</option><option>MEDIUM</option><option>HIGH</option></select></label>
        </div>
        <button className="btn btn-quiet justify-self-start" disabled={!who}>Evaluate</button>
        {result && (
          <div className="grid gap-2 rounded-md border border-rule px-3 py-3">
            <p className="font-semibold">Result: {decision[result.decision]}</p>
            <ul className="grid gap-1 text-sm">{result.policies.map((p) => (
              <li key={p.id} className="flex flex-wrap items-baseline gap-x-2"><span className={p.matched ? "font-medium" : "text-ink-faint"}>{p.name}</span>
                <span className="text-ink-faint">{p.matched ? (p.enforced ? `applies: ${p.control === "BLOCK" ? "block" : "MFA"}` : `would ${p.control === "BLOCK" ? "block" : "require MFA"} (report only)`) : p.why.toLowerCase()}</span></li>))}</ul>
          </div>
        )}
      </form>
    </Section>
  );
}

function Locations({ admin }: { admin: boolean }) {
  const { data, reload } = useLoad(() => get<Location[]>("/api/admin/locations"));
  const [name, setName] = useState("");
  const [cidrs, setCidrs] = useState("");
  const [error, setError] = useState<string | null>(null);
  async function add(e: React.FormEvent) {
    e.preventDefault();
    try { await post("/api/admin/locations", { name, cidrs: cidrs.split(/[\s,]+/).filter(Boolean), trusted: true }); setName(""); setCidrs(""); setError(null); reload(); }
    catch (err) { setError(err instanceof ApiError ? err.problem.detail : "Couldn't add it."); }
  }
  return (
    <Section title="Trusted locations">
      <ul className="divide-y divide-rule-soft">{data?.map((l) => (
        <li key={l.id} className="flex items-center justify-between gap-3 px-4 py-2.5"><span className="font-medium">{l.name}</span><span className="mono text-ink-soft">{l.cidrs.join(", ")}</span>
          {admin && <button className="text-sm text-bad" onClick={async () => { await del(`/api/admin/locations/${l.id}`); reload(); }}>Remove</button>}</li>))}</ul>
      {admin && (
        <form onSubmit={add} className="grid gap-2 border-t border-rule px-4 py-3 sm:grid-cols-[1fr_1fr_auto] sm:items-end">
          <label className="field">Name<input required value={name} onChange={(e) => setName(e.target.value)} /></label>
          <label className="field">IP ranges<input required className="mono" placeholder="203.0.113.0/24" value={cidrs} onChange={(e) => setCidrs(e.target.value)} /></label>
          <button className="btn btn-quiet">Add</button>
          <div className="sm:col-span-3"><ErrorNote message={error} /></div>
        </form>
      )}
    </Section>
  );
}
