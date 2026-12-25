import { useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { Bot, Cable, Download, Plus, ServerCog, ShieldAlert } from "lucide-react";
import { ApiError, del, get, post, type Application, type Entitlement, type Identity, type Page } from "../../lib/api";
import { useLoad } from "../../lib/useLoad";
import { ago, date, dateTime } from "../../lib/format";
import { useSession } from "../../lib/session";
import { FINDING, KIND, type Finding, type Scope, type WEvent, type Workload, type WorkloadKind } from "../../lib/workloads";
import { Copyable, Empty, ErrorNote, Loading, Modal, Notice, PageHeader, Section, Stat, StatStrip, Tag } from "../../components/ui";

const tabs = [["inventory", "Inventory"], ["findings", "Least privilege"], ["activity", "Token activity"], ["scopes", "API scopes"]] as const;
const kindIcon: Record<WorkloadKind, typeof Bot> = { AI_AGENT: Bot, SERVICE: ServerCog, INTEGRATION: Cable };

export function KindLabel({ kind }: { kind: WorkloadKind }) {
  const Icon = kindIcon[kind];
  return <span className="inline-flex items-center gap-1.5 text-ink-soft"><Icon className="size-4 text-verdigris" aria-hidden />{KIND[kind]}</span>;
}

export function WorkloadStatus({ w }: { w: Pick<Workload, "status" | "expiresAt"> }) {
  if (w.status === "SUSPENDED") return <Tag tone="bad">Suspended</Tag>;
  if (w.status === "RETIRED") return <Tag tone="muted">Retired</Tag>;
  if (new Date(w.expiresAt) < new Date()) return <Tag tone="warn">Past end date</Tag>;
  return <Tag tone="ok">Active</Tag>;
}

export function Severity({ s }: { s: Finding["severity"] }) {
  return s === "HIGH" ? <Tag tone="bad">High</Tag> : s === "MEDIUM" ? <Tag tone="warn">Medium</Tag> : <Tag tone="muted">Low</Tag>;
}

export function Workloads() {
  const [params, setParams] = useSearchParams();
  const tab = params.get("tab") ?? "inventory";
  const kind = params.get("kind") ?? "";
  const { me } = useSession();
  const admin = me?.consoleRole === "ADMIN";
  const data = useLoad(() => get<{ workloads: Workload[]; counts: Record<string, number>; findings: number }>(`/api/admin/workloads${kind ? `?kind=${kind}` : ""}`), [kind]);
  const [creating, setCreating] = useState(false);

  return (
    <>
      <PageHeader title="Workloads and agents"
                  intro="Non-human identities: AI agents, service accounts and integrations. Each has an accountable owner, a purpose, an end date and only the API scopes it was granted."
                  actions={<>
                    <a className="btn btn-quiet" href="/api/admin/workloads/export.csv"><Download className="size-4" aria-hidden /> Evidence (CSV)</a>
                    {admin && <button className="btn btn-primary" onClick={() => setCreating(true)}><Plus className="size-4" aria-hidden /> Add workload</button>}
                  </>} />
      {data.data && (
        <div className="mb-5"><StatStrip>
          <Stat label="AI agents" value={data.data.counts.AI_AGENT} to="/admin/workloads?kind=AI_AGENT" note="Act with tool scopes, some for a signed-in person" />
          <Stat label="Service accounts and integrations" value={data.data.counts.SERVICE + data.data.counts.INTEGRATION} note="Act for themselves" />
          <Stat label="Least-privilege findings" value={data.data.findings} to="/admin/workloads?tab=findings" tone={data.data.findings ? "warn" : undefined}
                note="Unused scopes, old secrets, missing owners" />
          <Stat label="Suspended" value={data.data.counts.SUSPENDED} note="Stopped with the kill switch" tone={data.data.counts.SUSPENDED ? "bad" : undefined} />
        </StatStrip></div>
      )}
      <div role="tablist" className="mb-5 flex flex-wrap gap-1 border-b border-rule">
        {tabs.map(([k, label]) => (
          <button key={k} role="tab" aria-selected={tab === k} onClick={() => setParams({ tab: k })}
                  className={`-mb-px border-b-2 px-3 py-2 text-sm font-semibold ${tab === k ? "border-verdigris text-ink" : "border-transparent text-ink-soft hover:text-ink"}`}>{label}</button>
        ))}
      </div>
      {tab === "inventory" && <Inventory data={data.data?.workloads} kind={kind} setKind={(k) => setParams(k ? { kind: k } : {})} />}
      {tab === "findings" && <Findings />}
      {tab === "activity" && <Activity />}
      {tab === "scopes" && <Scopes admin={admin} />}
      {creating && <CreateWorkload onClose={() => setCreating(false)} />}
    </>
  );
}

function Inventory({ data, kind, setKind }: { data?: Workload[]; kind: string; setKind: (k: string) => void }) {
  const navigate = useNavigate();
  if (!data) return <Loading />;
  return (
    <Section title="Inventory" aside={
      <select className="h-8 rounded-md border border-rule bg-sheet px-2 text-[0.8125rem]" value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Kind">
        <option value="">All kinds</option><option value="AI_AGENT">AI agents</option><option value="SERVICE">Service accounts</option><option value="INTEGRATION">Integrations</option>
      </select>}>
      {data.length === 0 ? <Empty title="No workloads yet">Add the AI agents and services that call your APIs, so each has an owner and only the scopes it needs.</Empty> : (
        <div className="overflow-x-auto"><table className="table">
          <thead><tr><th>Name</th><th>Kind</th><th>Owner</th><th>Scopes</th><th>Acts for people</th><th>Last used</th><th>Ends</th><th>Status</th></tr></thead>
          <tbody>{data.map((w) => (
            <tr key={w.id} className="link" onClick={() => navigate(`/admin/workloads/${w.id}`)}>
              <td><Link to={`/admin/workloads/${w.id}`} className="font-semibold hover:underline" onClick={(e) => e.stopPropagation()}>{w.name}</Link>
                <span className="mono block text-xs text-ink-faint">{w.clientId}</span></td>
              <td><KindLabel kind={w.kind} /></td>
              <td>{w.ownerName}{w.ownerStatus !== "ACTIVE" && <span className="block text-xs font-semibold text-bad">Left the company</span>}</td>
              <td className="num">{w.scopes}{w.highRiskScopes > 0 && <span className="ml-1.5 text-xs font-semibold text-warn">{w.highRiskScopes} high risk</span>}</td>
              <td>{w.delegation ? <>Yes, in {w.hostAppName}</> : <span className="text-ink-faint">No</span>}</td>
              <td className="whitespace-nowrap">{w.lastUsedAt ? ago(w.lastUsedAt) : <span className="text-ink-faint">Never</span>}</td>
              <td className="whitespace-nowrap">{date(w.expiresAt)}</td>
              <td><WorkloadStatus w={w} /></td>
            </tr>
          ))}</tbody>
        </table></div>
      )}
    </Section>
  );
}

function Findings() {
  const f = useLoad(() => get<Finding[]>("/api/admin/workload-findings"));
  if (!f.data) return <Loading />;
  return (
    <Section title="Least privilege" description="Recomputed on every visit from grants, token use and owners">
      {f.data.length === 0 ? <Empty title="Nothing to tighten">Every workload uses the scopes it holds, has an owner and a fresh secret.</Empty> : (
        <div className="overflow-x-auto"><table className="table">
          <thead><tr><th>Severity</th><th>Workload</th><th>Finding</th><th>What to do</th></tr></thead>
          <tbody>{f.data.map((x, i) => (
            <tr key={i}>
              <td><Severity s={x.severity} /></td>
              <td><Link className="font-semibold hover:underline" to={`/admin/workloads/${x.workloadId}`}>{x.workloadName}</Link></td>
              <td><span className="font-medium">{FINDING[x.type] ?? x.type}{x.scope && <>: <code className="mono">{x.scope}</code></>}</span>
                <span className="block text-ink-soft">{x.message}</span></td>
              <td><Link className="textlink" to={`/admin/workloads/${x.workloadId}`}>{x.action}</Link></td>
            </tr>
          ))}</tbody>
        </table></div>
      )}
    </Section>
  );
}

export function EventsTable({ events, showWorkload }: { events: WEvent[]; showWorkload: boolean }) {
  if (events.length === 0) return <Empty title="No tokens yet" />;
  return (
    <div className="overflow-x-auto"><table className="table">
      <thead><tr><th>When</th>{showWorkload && <th>Workload</th>}<th>For</th><th>Scopes</th><th>Result</th></tr></thead>
      <tbody>{events.map((e) => (
        <tr key={e.id}>
          <td className="whitespace-nowrap">{dateTime(e.at)}</td>
          {showWorkload && <td>{e.workloadId ? <Link to={`/admin/workloads/${e.workloadId}`} className="font-medium hover:underline">{e.workloadName}</Link> : e.clientId}</td>}
          <td>{e.onBehalfOfName ? <>{e.onBehalfOfName}<span className="block text-xs text-ink-faint">Agent acting for them</span></> : <span className="text-ink-soft">Itself</span>}</td>
          <td>{e.scopes.map((s) => <code key={s} className="mono mr-1.5 inline-block text-xs">{s}</code>)}</td>
          <td>{e.result === "ISSUED" ? <Tag tone="ok">Issued</Tag> : <Tag tone="bad">Refused</Tag>}
            {e.reason && <span className="block max-w-[38ch] text-xs text-ink-soft">{e.reason}</span>}</td>
        </tr>
      ))}</tbody>
    </table></div>
  );
}

function Activity() {
  const ev = useLoad(() => get<WEvent[]>("/api/admin/workload-events?limit=150"));
  if (!ev.data) return <Loading />;
  return <Section title="Token activity" description="Every token a workload asked for, issued or refused, and who an agent acted for"><EventsTable events={ev.data} showWorkload /></Section>;
}

function Scopes({ admin }: { admin: boolean }) {
  const scopes = useLoad(() => get<Scope[]>("/api/admin/scopes"));
  const apps = useLoad(() => get<Application[]>("/api/admin/applications"));
  const [adding, setAdding] = useState(false);
  if (!scopes.data) return <Loading />;
  return (
    <Section title="API scopes" description="What each application's API lets a workload do: the tools an agent can be given"
             aside={admin && <button className="btn btn-quiet btn-sm" onClick={() => setAdding(true)}><Plus className="size-4" aria-hidden /> Add scope</button>}>
      {scopes.data.length === 0 ? <Empty title="No scopes yet">Define what your APIs allow, like payments.read or refunds.create.</Empty> : (
        <div className="overflow-x-auto"><table className="table">
          <thead><tr><th>Scope</th><th>Application</th><th>Risk</th><th>When an agent acts for a person, the person needs</th><th>Workloads</th><th /></tr></thead>
          <tbody>{scopes.data.map((s) => (
            <tr key={s.id}>
              <td><code className="mono font-semibold">{s.name}</code>{s.description && <span className="block text-xs text-ink-soft">{s.description}</span>}</td>
              <td>{s.appName}</td>
              <td>{s.risk === "HIGH" ? <Tag tone="bad">High</Tag> : s.risk === "MEDIUM" ? <Tag tone="warn">Medium</Tag> : <Tag tone="muted">Low</Tag>}</td>
              <td>{s.entitlementName ?? <span className="text-ink-soft">Any access to {s.appName}</span>}</td>
              <td className="num">{s.workloads}</td>
              <td className="r">{admin && <button className="btn btn-quiet btn-sm" onClick={async () => {
                if (confirm(`Delete ${s.name}? ${s.workloads} workloads lose it.`)) { await del(`/api/admin/scopes/${s.id}`); scopes.reload(); }
              }}>Delete</button>}</td>
            </tr>
          ))}</tbody>
        </table></div>
      )}
      {adding && apps.data && <AddScope apps={apps.data} onClose={() => setAdding(false)} onDone={scopes.reload} />}
    </Section>
  );
}

function AddScope({ apps, onClose, onDone }: { apps: Application[]; onClose: () => void; onDone: () => void }) {
  const [appId, setAppId] = useState(apps[0]?.id ?? "");
  const [action, setAction] = useState("");
  const [description, setDescription] = useState("");
  const [risk, setRisk] = useState("LOW");
  const [entitlementId, setEntitlementId] = useState("");
  const [error, setError] = useState<string | null>(null);
  const ents = useLoad(() => appId ? get<{ entitlements: Entitlement[] }>(`/api/admin/applications/${appId}`) : Promise.resolve({ entitlements: [] }), [appId]);
  const app = apps.find((a) => a.id === appId);
  const prefix = (app?.name ?? "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/(^-|-$)/g, "");
  return (
    <Modal open title="Add an API scope" onClose={onClose}>
      <form className="grid gap-4" onSubmit={async (e) => {
        e.preventDefault(); setError(null);
        try { await post(`/api/admin/applications/${appId}/scopes`, { action, description, risk, entitlementId: entitlementId || null }); onDone(); onClose(); }
        catch (err) { setError(err instanceof ApiError ? err.problem.detail : "Couldn't save."); }
      }}>
        <label className="field">Application<select value={appId} onChange={(e) => { setAppId(e.target.value); setEntitlementId(""); }}>{apps.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select></label>
        <label className="field">Action<input value={action} onChange={(e) => setAction(e.target.value)} placeholder="refunds.create" required />
          <span className="hint">The scope will be <code className="mono">{prefix}:{action || "action"}</code></span></label>
        <label className="field">What it allows<input value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Refund a payment to the customer" /></label>
        <label className="field">Risk<select value={risk} onChange={(e) => setRisk(e.target.value)}>
          <option value="LOW">Low: reads, no money or personal data moves</option><option value="MEDIUM">Medium: changes data</option>
          <option value="HIGH">High: moves money, personal data or production (always granted with an end date)</option></select></label>
        <label className="field">A person needs this access for an agent to use it for them
          <select value={entitlementId} onChange={(e) => setEntitlementId(e.target.value)}>
            <option value="">Any access to {app?.name}</option>
            {ents.data?.entitlements.map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}
          </select></label>
        <ErrorNote message={error} />
        <div className="flex justify-end gap-2"><button type="button" className="btn btn-quiet" onClick={onClose}>Cancel</button><button className="btn btn-primary">Add scope</button></div>
      </form>
    </Modal>
  );
}

export function PersonPicker({ label, value, onChange, optional }: { label: string; value: string; onChange: (id: string) => void; optional?: boolean }) {
  const people = useLoad(() => get<Page<Identity>>("/api/admin/identities?size=200&status=ACTIVE"));
  return (
    <label className="field">{label}
      <select value={value} onChange={(e) => onChange(e.target.value)} required={!optional}>
        <option value="">{optional ? "Nobody" : "Choose a person"}</option>
        {people.data?.items.filter((p) => p.employeeType !== "SERVICE").map((p) => <option key={p.id} value={p.id}>{p.displayName} ({p.username})</option>)}
      </select>
    </label>
  );
}

function CreateWorkload({ onClose }: { onClose: () => void }) {
  const navigate = useNavigate();
  const apps = useLoad(() => get<Application[]>("/api/admin/applications"));
  const [f, setF] = useState({ name: "", kind: "AI_AGENT" as WorkloadKind, purpose: "", environment: "PRODUCTION", ownerId: "", backupOwnerId: "",
    delegation: false, hostAppId: "", model: "", runtime: "" });
  const [error, setError] = useState<string | null>(null);
  const [created, setCreated] = useState<{ workload: Workload; clientSecret: string } | null>(null);
  const set = (k: keyof typeof f, v: string | boolean) => setF({ ...f, [k]: v });
  if (created) {
    return (
      <Modal open title={`${created.workload.name} is ready`} onClose={() => navigate(`/admin/workloads/${created.workload.id}`)}>
        <div className="grid gap-4">
          <Notice tone="warn">Copy the secret now. Janus keeps only a hash, so it can't be shown again.</Notice>
          <div className="grid gap-1 text-sm"><span className="font-semibold text-ink-soft">Client id</span><Copyable value={created.workload.clientId} label="client id" /></div>
          <div className="grid gap-1 text-sm"><span className="font-semibold text-ink-soft">Client secret</span><Copyable value={created.clientSecret} label="client secret" /></div>
          <p className="text-sm text-ink-soft">It has no scopes yet. Grant only what it needs on the next page.</p>
          <div className="flex justify-end"><button className="btn btn-primary" onClick={() => navigate(`/admin/workloads/${created.workload.id}`)}>Grant scopes</button></div>
        </div>
      </Modal>
    );
  }
  return (
    <Modal open wide title="Add a workload" onClose={onClose}>
      <form className="grid gap-4" onSubmit={async (e) => {
        e.preventDefault(); setError(null);
        try {
          setCreated(await post("/api/admin/workloads", { ...f, backupOwnerId: f.backupOwnerId || null, hostAppId: f.delegation ? f.hostAppId : null,
            delegation: f.kind === "AI_AGENT" && f.delegation }));
        } catch (err) { setError(err instanceof ApiError ? err.problem.detail : "Couldn't save."); }
      }}>
        <div className="grid gap-4 sm:grid-cols-2">
          <label className="field">Name<input value={f.name} onChange={(e) => set("name", e.target.value)} required placeholder="Support agent" /></label>
          <label className="field">Kind<select value={f.kind} onChange={(e) => set("kind", e.target.value)}>
            <option value="AI_AGENT">AI agent</option><option value="SERVICE">Service account</option><option value="INTEGRATION">Integration</option></select></label>
        </div>
        <label className="field">What it does<textarea rows={2} value={f.purpose} onChange={(e) => set("purpose", e.target.value)} required
                                                       placeholder="Answers parents' payment questions and proposes refunds for the support agent to confirm" />
          <span className="hint">Reviewers and auditors read this.</span></label>
        <div className="grid gap-4 sm:grid-cols-2">
          <PersonPicker label="Owner (accountable for it)" value={f.ownerId} onChange={(v) => set("ownerId", v)} />
          <PersonPicker label="Backup owner" value={f.backupOwnerId} onChange={(v) => set("backupOwnerId", v)} optional />
        </div>
        {f.kind === "AI_AGENT" && (
          <>
            <div className="grid gap-4 sm:grid-cols-2">
              <label className="field">Model<input value={f.model} onChange={(e) => set("model", e.target.value)} placeholder="claude-sonnet-5-5" /></label>
              <label className="field">Runs in<input value={f.runtime} onChange={(e) => set("runtime", e.target.value)} placeholder="MCP server in Munim" /></label>
            </div>
            <label className="flex items-start gap-2 text-sm"><input type="checkbox" className="mt-1" checked={f.delegation} onChange={(e) => set("delegation", e.target.checked)} />
              <span><span className="font-semibold">It acts for the signed-in person</span>
                <span className="block text-ink-soft">With a person's token from the host app, it gets only scopes both it and that person are allowed. Its tokens name the person and the agent.</span></span></label>
            {f.delegation && <label className="field">Host application<select value={f.hostAppId} onChange={(e) => set("hostAppId", e.target.value)} required>
              <option value="">Choose the app people use it in</option>
              {apps.data?.filter((a) => a.clientId).map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select></label>}
          </>
        )}
        <p className="text-sm text-ink-soft">{f.kind === "AI_AGENT" ? "AI agents get 5-minute tokens and end after 90 days unless the owner confirms they're still needed."
          : "Service accounts get 15-minute tokens and end after a year unless the owner confirms they're still needed."}</p>
        <ErrorNote message={error} />
        <div className="flex justify-end gap-2"><button type="button" className="btn btn-quiet" onClick={onClose}>Cancel</button><button className="btn btn-primary">Create</button></div>
      </form>
    </Modal>
  );
}

export { ShieldAlert };
