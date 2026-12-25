import { useState } from "react";
import { Link, useParams } from "react-router";
import { KeyRound, Pause, Play, Power, RefreshCw, ShieldCheck, Trash2 } from "lucide-react";
import { ApiError, del, get, post, put } from "../../lib/api";
import { useLoad } from "../../lib/useLoad";
import { ago, date } from "../../lib/format";
import { useSession } from "../../lib/session";
import { FINDING, type Finding, type Scope, type WEvent, type WGrant, type Workload } from "../../lib/workloads";
import { Copyable, Empty, ErrorNote, Loading, Modal, Notice, PageHeader, Section, Tag } from "../../components/ui";
import { EventsTable, KindLabel, PersonPicker, Severity, WorkloadStatus } from "./Workloads";

type Detail = { workload: Workload; grants: WGrant[]; events: WEvent[]; findings: Finding[]; scopes: Scope[]; tokenEndpoint: string };

export function WorkloadDetail() {
  const { id } = useParams();
  const { me } = useSession();
  const admin = me?.consoleRole === "ADMIN";
  const { data, error, reload, setData } = useLoad(() => get<Detail>(`/api/admin/workloads/${id}`), [id]);
  const [granting, setGranting] = useState(false);
  const [editing, setEditing] = useState(false);
  const [secret, setSecret] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  if (error) return <ErrorNote message={error} />;
  if (!data) return <Loading />;
  const w = data.workload;
  const act = async (fn: () => Promise<unknown>) => {
    setActionError(null);
    try { const r = await fn(); if (r && typeof r === "object" && "workload" in (r as object)) setData(r as Detail); else reload(); }
    catch (e) { setActionError(e instanceof ApiError ? e.problem.detail : "That didn't work."); }
  };
  const issuer = window.location.origin;
  const exampleScope = data.grants[0]?.scope ?? "app:scope";

  return (
    <>
      <PageHeader crumbs={[{ to: "/admin/workloads", label: "Workloads and agents" }]} title={w.name}
                  meta={<><WorkloadStatus w={w} /><KindLabel kind={w.kind} /></>}
                  intro={w.purpose}
                  actions={admin && w.status !== "RETIRED" && <>
                    <button className="btn btn-quiet" onClick={() => setEditing(true)}>Edit</button>
                    {w.status === "ACTIVE" && <button className="btn btn-quiet" onClick={() => act(() => post(`/api/admin/workloads/${w.id}/attest`))}>
                      <ShieldCheck className="size-4" aria-hidden /> Confirm still needed</button>}
                    <button className="btn btn-quiet" onClick={async () => {
                      if (confirm("Create a new secret? The old one stops working at once.")) {
                        try { setSecret((await post<{ clientSecret: string }>(`/api/admin/workloads/${w.id}/secret`)).clientSecret); reload(); }
                        catch (e) { setActionError(e instanceof ApiError ? e.problem.detail : "That didn't work."); }
                      }
                    }}><RefreshCw className="size-4" aria-hidden /> New secret</button>
                    {w.status === "ACTIVE" ? (
                      <button className="btn btn-danger" onClick={() => {
                        const reason = prompt(`Suspend ${w.name}? It gets no new tokens and its tokens are revoked. Why?`);
                        if (reason) act(() => post(`/api/admin/workloads/${w.id}/suspend`, { reason }));
                      }}><Pause className="size-4" aria-hidden /> Suspend now</button>
                    ) : (
                      <button className="btn btn-quiet" onClick={() => act(() => post(`/api/admin/workloads/${w.id}/resume`))}><Play className="size-4" aria-hidden /> Resume</button>
                    )}
                    <button className="btn btn-quiet" onClick={() => {
                      const reason = prompt(`Retire ${w.name}? Its scopes and credentials are removed for good. Why?`);
                      if (reason) act(() => post(`/api/admin/workloads/${w.id}/retire`, { reason }));
                    }}><Power className="size-4" aria-hidden /> Retire</button>
                  </>} />
      {w.status === "SUSPENDED" && <div className="mb-4"><Notice tone="warn">Suspended: {w.statusReason}</Notice></div>}
      <ErrorNote message={actionError} />
      {secret && (
        <div className="mb-5 grid gap-2 rounded-lg border border-rule bg-sheet p-4">
          <Notice tone="warn">Copy the new secret now; it can't be shown again. The old one no longer works.</Notice>
          <Copyable value={secret} label="client secret" />
        </div>
      )}
      {data.findings.length > 0 && (
        <Section title="Least-privilege findings" className="mb-5">
          <ul className="divide-y divide-rule-soft">{data.findings.map((f, i) => (
            <li key={i} className="flex flex-wrap items-center gap-3 px-4 py-2.5">
              <Severity s={f.severity} />
              <span className="flex-1"><span className="font-medium">{FINDING[f.type] ?? f.type}{f.scope && <>: <code className="mono">{f.scope}</code></>}</span>
                <span className="ml-2 text-ink-soft">{f.message}</span></span>
              {admin && f.type === "UNUSED_SCOPE" && f.scopeId &&
                <button className="btn btn-quiet btn-sm" onClick={() => act(() => del(`/api/admin/workloads/${w.id}/grants/${f.scopeId}?reason=${encodeURIComponent("Unused for 30 days")}`))}>Remove scope</button>}
            </li>
          ))}</ul>
        </Section>
      )}

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1.7fr)_minmax(0,1fr)]">
        <div className="grid min-w-0 gap-5">
          <Section title="Scopes" description="Only these can appear in its tokens"
                   aside={admin && w.status === "ACTIVE" && <button className="btn btn-quiet btn-sm" onClick={() => setGranting(true)}>Grant a scope</button>}>
            {data.grants.length === 0 ? <Empty title="No scopes">It can't get a token for anything yet.</Empty> : (
              <div className="overflow-x-auto"><table className="table">
                <thead><tr><th>Scope</th><th>Why</th><th>Used</th><th>Ends</th><th /></tr></thead>
                <tbody>{data.grants.map((g) => (
                  <tr key={g.scopeId}>
                    <td><code className="mono font-semibold">{g.scope}</code>
                      <span className="mt-0.5 flex items-center gap-1.5">{g.risk === "HIGH" ? <Tag tone="bad">High risk</Tag> : g.risk === "MEDIUM" ? <Tag tone="warn">Medium</Tag> : <Tag tone="muted">Low</Tag>}</span></td>
                    <td className="max-w-[32ch]">{g.justification}<span className="block text-xs text-ink-faint">Granted by {g.grantedBy}, {date(g.grantedAt)}</span></td>
                    <td className="whitespace-nowrap">{g.lastUsedAt ? <>{ago(g.lastUsedAt)}<span className="block text-xs text-ink-faint">{g.uses.toLocaleString("en-IN")} tokens</span></> : <span className="font-semibold text-warn">Never</span>}</td>
                    <td className="whitespace-nowrap">{g.expiresAt ? date(g.expiresAt) : <span className="text-ink-faint">With the workload</span>}</td>
                    <td className="r">{admin && <button className="btn btn-quiet btn-sm" aria-label={`Remove ${g.scope}`} onClick={() => {
                      if (confirm(`Remove ${g.scope}?`)) act(() => del(`/api/admin/workloads/${w.id}/grants/${g.scopeId}`));
                    }}><Trash2 className="size-4" aria-hidden /></button>}</td>
                  </tr>
                ))}</tbody>
              </table></div>
            )}
          </Section>
          <Section title="Token activity" description="Last 20 tokens asked for" aside={<Link className="textlink text-[0.8125rem]" to="/admin/workloads?tab=activity">All activity</Link>}><EventsTable events={data.events} showWorkload={false} /></Section>
        </div>
        <div className="grid content-start gap-5">
          <Section title="Details">
            <dl className="grid gap-2.5 px-4 py-4 text-[0.8125rem]">
              <Row k="Owner">{w.ownerName}{w.ownerStatus !== "ACTIVE" && <span className="ml-1 font-semibold text-bad">(left)</span>}</Row>
              <Row k="Backup owner">{w.backupOwnerName ?? "None"}</Row>
              <Row k="Environment">{w.environment.toLowerCase()}</Row>
              {w.kind === "AI_AGENT" && <Row k="Model">{w.model ?? "-"}</Row>}
              {w.runtime && <Row k="Runs in">{w.runtime}</Row>}
              <Row k="Acts for people">{w.delegation ? `Yes, users of ${w.hostAppName}` : "No, only for itself"}</Row>
              <Row k="Token lifetime">{w.tokenMinutes} minutes</Row>
              <Row k="Secret created">{date(w.secretCreatedAt)}</Row>
              <Row k="Owner confirmed">{ago(w.attestedAt)}</Row>
              <Row k="Ends">{date(w.expiresAt)}</Row>
              <Row k="Created">{date(w.createdAt)}</Row>
            </dl>
          </Section>
          <Section title="Connect it">
            <div className="grid gap-3 px-4 py-4 text-[0.8125rem]">
              <div><p className="mb-1 text-ink-soft">Client id</p><Copyable value={w.clientId} label="client id" /></div>
              <div><p className="mb-1 text-ink-soft">For itself (client credentials)</p>
                <pre className="mono overflow-x-auto whitespace-pre rounded-md bg-[#f4f6f8] p-3 text-[0.72rem] leading-relaxed">{`curl -u ${w.clientId}:$SECRET \\
  -d grant_type=client_credentials \\
  -d scope=${exampleScope} \\
  ${issuer}/oauth2/token`}</pre></div>
              {w.delegation && <div><p className="mb-1 text-ink-soft">For the signed-in person (token exchange)</p>
                <pre className="mono overflow-x-auto whitespace-pre rounded-md bg-[#f4f6f8] p-3 text-[0.72rem] leading-relaxed">{`curl -u ${w.clientId}:$SECRET \\
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \\
  -d subject_token=$USER_ACCESS_TOKEN \\
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \\
  -d scope=${exampleScope} \\
  ${issuer}/oauth2/token`}</pre>
                <p className="mt-1 text-xs text-ink-faint">The token's <code className="mono">sub</code> is the person and <code className="mono">act.sub</code> is this agent.</p></div>}
            </div>
          </Section>
        </div>
      </div>
      {granting && <GrantScope w={w} scopes={data.scopes} held={data.grants.map((g) => g.scopeId)} onClose={() => setGranting(false)} onDone={setData} />}
      {editing && <EditWorkload w={w} onClose={() => setEditing(false)} onDone={reload} />}
    </>
  );
}

function Row({ k, children }: { k: string; children: React.ReactNode }) {
  return <div className="grid grid-cols-[8.5rem_1fr] gap-2"><dt className="text-ink-soft">{k}</dt><dd className="min-w-0">{children}</dd></div>;
}

function GrantScope({ w, scopes, held, onClose, onDone }: { w: Workload; scopes: Scope[]; held: string[]; onClose: () => void; onDone: (d: Detail) => void }) {
  const available = scopes.filter((s) => !held.includes(s.id));
  const [scopeId, setScopeId] = useState(available[0]?.id ?? "");
  const [justification, setJustification] = useState("");
  const [days, setDays] = useState("");
  const [error, setError] = useState<string | null>(null);
  const scope = scopes.find((s) => s.id === scopeId);
  return (
    <Modal open title={`Grant a scope to ${w.name}`} onClose={onClose}>
      {available.length === 0 ? <p className="text-ink-soft">It already holds every scope. Add scopes under API scopes.</p> : (
        <form className="grid gap-4" onSubmit={async (e) => {
          e.preventDefault(); setError(null);
          const expiresAt = days ? new Date(Date.now() + Number(days) * 86400000).toISOString() : null;
          try { onDone(await post<Detail>(`/api/admin/workloads/${w.id}/grants`, { scopeId, justification, expiresAt })); onClose(); }
          catch (err) { setError(err instanceof ApiError ? err.problem.detail : "Couldn't grant."); }
        }}>
          <label className="field">Scope<select value={scopeId} onChange={(e) => setScopeId(e.target.value)}>
            {available.map((s) => <option key={s.id} value={s.id}>{s.name} ({s.risk.toLowerCase()} risk)</option>)}</select>
            {scope?.description && <span className="hint">{scope.description}</span>}</label>
          <label className="field">Why it needs this<textarea rows={2} value={justification} onChange={(e) => setJustification(e.target.value)} required
                                                             placeholder="Looks up the payment the parent is asking about" /></label>
          <label className="field">Ends after<select value={days} onChange={(e) => setDays(e.target.value)}>
            {scope?.risk !== "HIGH" && <option value="">With the workload</option>}
            <option value="7">7 days</option><option value="30">30 days</option><option value="90">90 days</option></select>
            {scope?.risk === "HIGH" && <span className="hint">High-risk scopes always end, within 90 days (30 if you don't choose).</span>}</label>
          {w.kind === "AI_AGENT" && !w.delegation && scope?.risk === "HIGH" &&
            <Notice tone="warn">This agent acts for itself, so nobody stands behind each use of a high-risk scope. Prefer letting it act only for a signed-in person.</Notice>}
          <ErrorNote message={error} />
          <div className="flex justify-end gap-2"><button type="button" className="btn btn-quiet" onClick={onClose}>Cancel</button>
            <button className="btn btn-primary"><KeyRound className="size-4" aria-hidden /> Grant</button></div>
        </form>
      )}
    </Modal>
  );
}

function EditWorkload({ w, onClose, onDone }: { w: Workload; onClose: () => void; onDone: () => void }) {
  const apps = useLoad(() => get<{ id: string; name: string; clientId: string | null }[]>("/api/admin/applications"));
  const [f, setF] = useState({ name: w.name, purpose: w.purpose, environment: w.environment, ownerId: w.ownerId, backupOwnerId: w.backupOwnerId ?? "",
    delegation: w.delegation, hostAppId: w.hostAppId ?? "", model: w.model ?? "", runtime: w.runtime ?? "", tokenMinutes: String(w.tokenMinutes) });
  const [error, setError] = useState<string | null>(null);
  const set = (k: keyof typeof f, v: string | boolean) => setF({ ...f, [k]: v });
  return (
    <Modal open wide title={`Edit ${w.name}`} onClose={onClose}>
      <form className="grid gap-4" onSubmit={async (e) => {
        e.preventDefault(); setError(null);
        try {
          await put(`/api/admin/workloads/${w.id}`, { ...f, kind: w.kind, backupOwnerId: f.backupOwnerId || null, hostAppId: f.delegation ? f.hostAppId : null,
            tokenMinutes: Number(f.tokenMinutes), expiresAt: null });
          onDone(); onClose();
        } catch (err) { setError(err instanceof ApiError ? err.problem.detail : "Couldn't save."); }
      }}>
        <label className="field">Name<input value={f.name} onChange={(e) => set("name", e.target.value)} required /></label>
        <label className="field">What it does<textarea rows={2} value={f.purpose} onChange={(e) => set("purpose", e.target.value)} required /></label>
        <div className="grid gap-4 sm:grid-cols-2">
          <PersonPicker label="Owner" value={f.ownerId} onChange={(v) => set("ownerId", v)} />
          <PersonPicker label="Backup owner" value={f.backupOwnerId} onChange={(v) => set("backupOwnerId", v)} optional />
          <label className="field">Token lifetime (minutes)<input type="number" min={1} max={60} value={f.tokenMinutes} onChange={(e) => set("tokenMinutes", e.target.value)} /></label>
          <label className="field">Environment<select value={f.environment} onChange={(e) => set("environment", e.target.value)}>
            <option>PRODUCTION</option><option>STAGING</option><option>DEVELOPMENT</option></select></label>
        </div>
        {w.kind === "AI_AGENT" && <>
          <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={f.delegation} onChange={(e) => set("delegation", e.target.checked)} /> It acts for the signed-in person</label>
          {f.delegation && <label className="field">Host application<select value={f.hostAppId} onChange={(e) => set("hostAppId", e.target.value)} required>
            <option value="">Choose</option>{apps.data?.filter((a) => a.clientId).map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select></label>}
        </>}
        <ErrorNote message={error} />
        <div className="flex justify-end gap-2"><button type="button" className="btn btn-quiet" onClick={onClose}>Cancel</button><button className="btn btn-primary">Save</button></div>
      </form>
    </Modal>
  );
}
