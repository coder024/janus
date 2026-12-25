import { useState } from "react";
import { Link } from "react-router";
import { Plus, Send } from "lucide-react";
import { ApiError, del, get, post, put } from "../../lib/api";
import { useLoad } from "../../lib/useLoad";
import { useSession } from "../../lib/session";
import { ago, dateTime, plural } from "../../lib/format";
import { SIGNAL_NAME, health, type Blocked, type Destination, type Receiver, type SentSignal, type Source } from "../../lib/security";
import { Copyable, Empty, ErrorNote, Loading, Modal, Notice, PageHeader, Section, Tag } from "../../components/ui";

type Data = { destinations: Destination[]; receivers: Receiver[]; signalLog: SentSignal[]; sources: Source[]; ingestUrl: string; ingestScope: string };

function Health({ d }: { d: { enabled: boolean; lastSuccessAt: string | null; lastErrorAt: string | null } }) {
  const h = health(d);
  if (h === "ok") return <Tag tone="ok">Working</Tag>;
  if (h === "failing") return <Tag tone="bad">Failing</Tag>;
  if (h === "off") return <Tag tone="muted">Off</Tag>;
  return <Tag tone="info">Waiting for events</Tag>;
}

export function SecurityIntegrations() {
  const { me } = useSession();
  const canEdit = me?.consoleRole === "ADMIN";
  const { data, error, reload } = useLoad(() => get<Data>("/api/admin/security/integrations"));
  const blocked = useLoad(() => get<Blocked[]>("/api/admin/security/blocked"));
  const [adding, setAdding] = useState<"SPLUNK_HEC" | "WEBHOOK" | "RECEIVER" | null>(null);
  const [result, setResult] = useState<{ tone: "ok" | "warn"; text: string } | null>(null);
  if (error) return <ErrorNote message={error} />;
  if (!data) return <Loading />;
  const origin = window.location.origin;

  async function test(path: string, name: string) {
    const r = await post<{ ok: boolean; status: number; response: string }>(path);
    setResult(r.ok ? { tone: "ok", text: `${name} accepted the test event (HTTP ${r.status}).` }
      : { tone: "warn", text: `${name} didn't accept it: ${r.status ? "HTTP " + r.status + ", " : ""}${r.response}` });
    reload();
  }

  return (
    <>
      <PageHeader title="SIEM and signals" crumbs={[{ to: "/admin/security", label: "Threat overview" }]}
                  intro="Stream every sign-in, change, workload token, alert and incident to Splunk or another SIEM, tell connected apps when to end a session, and take in events from systems like Rampart." />
      {result && <div className="mb-4"><Notice tone={result.tone}>{result.text}</Notice></div>}

      <Section title="SIEM destinations" description="Events go out in OCSF format, in order, and are kept until the destination accepts them"
               aside={canEdit && <span className="flex gap-2">
                 <button className="btn btn-quiet" onClick={() => setAdding("SPLUNK_HEC")}><Plus className="size-4" aria-hidden /> Splunk</button>
                 <button className="btn btn-quiet" onClick={() => setAdding("WEBHOOK")}><Plus className="size-4" aria-hidden /> Webhook</button></span>}>
        {data.destinations.length === 0 ? <Empty title="No SIEM connected">Add Splunk's HTTP Event Collector, or a webhook for Sentinel, Elastic, a SOAR or your own pipeline.</Empty> : (
          <ul className="divide-y divide-rule-soft">{data.destinations.map((d) => (
            <li key={d.id} className="grid gap-2 px-4 py-3 md:grid-cols-[1fr_auto] md:items-center">
              <div className="min-w-0">
                <p className="flex flex-wrap items-center gap-2 font-semibold">{d.name}<Tag tone="muted">{d.kind === "SPLUNK_HEC" ? "Splunk HEC" : "Signed webhook"}</Tag><Health d={d} /></p>
                <p className="mono truncate text-xs text-ink-faint">{d.url}{d.splunkIndex ? `  index=${d.splunkIndex}` : ""}</p>
                <p className="mt-1 text-[0.8125rem] text-ink-soft">{d.delivered.toLocaleString("en-IN")} delivered{d.lastSuccessAt ? `, last ${ago(d.lastSuccessAt)}` : ""}.
                  {d.backlog > 0 && ` ${plural(d.backlog, "event")} waiting since ${ago(d.oldestPending)}.`}</p>
                {health(d) === "failing" && <p className="mt-1 text-[0.8125rem] text-bad">{d.lastError} ({ago(d.lastErrorAt)}). Janus keeps retrying; nothing is dropped.</p>}
              </div>
              {canEdit && <div className="flex gap-2">
                <button className="btn btn-quiet" onClick={() => test(`/api/admin/security/siem/${d.id}/test`, d.name)}><Send className="size-4" aria-hidden /> Send test</button>
                <button className="btn btn-quiet" onClick={async () => { await put(`/api/admin/security/siem/${d.id}`, { name: d.name, kind: d.kind, url: d.url, splunkIndex: d.splunkIndex, enabled: !d.enabled }); reload(); }}>{d.enabled ? "Pause" : "Resume"}</button>
                <button className="btn btn-danger" onClick={async () => { if (confirm(`Remove ${d.name}? ${d.backlog} undelivered events will be dropped.`)) { await del(`/api/admin/security/siem/${d.id}`); reload(); } }}>Remove</button>
              </div>}
            </li>
          ))}</ul>
        )}
      </Section>

      <div className="mt-5 grid gap-5 xl:grid-cols-2">
        <Section title="Shared Signals receivers" description="Apps told within seconds when Janus ends a session, disables an account or changes someone's risk (OpenID CAEP and RISC)"
                 aside={canEdit && <button className="btn btn-quiet" onClick={() => setAdding("RECEIVER")}><Plus className="size-4" aria-hidden /> Receiver</button>}>
          {data.receivers.length === 0 ? <Empty title="No receivers">Add Rampart's /ssf/events endpoint so it ends sessions and takes back checked-out passwords when Janus does.</Empty> : (
            <ul className="divide-y divide-rule-soft">{data.receivers.map((r) => (
              <li key={r.id} className="px-4 py-3">
                <p className="flex flex-wrap items-center gap-2 font-semibold">{r.name}<Health d={r} /></p>
                <p className="mono truncate text-xs text-ink-faint">{r.endpoint}</p>
                <p className="mt-1 text-[0.8125rem] text-ink-soft">{plural(r.delivered, "signal")} delivered{r.pending ? `, ${r.pending} waiting` : ""}.
                  {health(r) === "failing" && <span className="text-bad"> {r.lastError}</span>}</p>
                {canEdit && <div className="mt-2 flex gap-2">
                  <button className="btn btn-quiet" onClick={() => test(`/api/admin/security/receivers/${r.id}/test`, r.name)}><Send className="size-4" aria-hidden /> Send test</button>
                  <button className="btn btn-danger" onClick={async () => { if (confirm(`Remove ${r.name}?`)) { await del(`/api/admin/security/receivers/${r.id}`); reload(); } }}>Remove</button>
                </div>}
              </li>
            ))}</ul>
          )}
        </Section>

        <Section title="Events into Janus" description="Systems that send their audit trail here for detection and SIEM export">
          <div className="grid gap-2 px-4 py-3 text-[0.8125rem]">
            <p>POST batches of events to <Copyable value={origin + data.ingestUrl} label="events URL" /> with a token from <span className="mono">/oauth2/token</span> (client credentials).</p>
            <p>Register the sender as a <Link className="textlink" to="/admin/workloads">workload</Link> of kind integration and grant it <Copyable value={data.ingestScope} label="scope" />.
              Suspending the workload stops its events at once.</p>
          </div>
          {data.sources.length > 0 && (
            <table className="table border-t border-rule-soft"><thead><tr><th>Source</th><th className="text-right">Events</th><th>Last received</th></tr></thead>
              <tbody>{data.sources.map((s) => <tr key={s.source}><td className="font-semibold capitalize">{s.source}</td><td className="num text-right">{s.events.toLocaleString("en-IN")}</td><td>{ago(s.lastReceivedAt)}</td></tr>)}</tbody></table>
          )}
        </Section>
      </div>

      <div className="mt-5 grid gap-5 xl:grid-cols-2">
        <Section title="Signals sent" description="The latest Security Event Tokens and how receivers answered">
          {data.signalLog.length === 0 ? <Empty title="None yet" /> : (
            <table className="table"><thead><tr><th>Signal</th><th>About</th><th>To</th><th>When</th></tr></thead>
              <tbody>{data.signalLog.slice(0, 12).map((s) => (
                <tr key={s.id}><td><p className="font-medium">{SIGNAL_NAME[s.eventType] ?? s.eventType}</p>{s.reason && <p className="max-w-[34ch] truncate text-xs text-ink-faint">{s.reason}</p>}</td>
                  <td>{s.subject}</td><td className="whitespace-nowrap">{s.receiver}<span className="block text-xs text-ink-faint">{s.status ? `HTTP ${s.status}` : "Not delivered"}</span></td><td className="whitespace-nowrap">{ago(s.at)}</td></tr>
              ))}</tbody></table>
          )}
        </Section>
        <Section title="Blocked IP addresses" description="Refused at sign-in and the token endpoint">
          {!blocked.data ? <Loading /> : blocked.data.length === 0 ? <Empty title="Nothing blocked" /> : (
            <table className="table"><thead><tr><th>Address</th><th>Why</th><th>Until</th><th /></tr></thead>
              <tbody>{blocked.data.map((b) => (
                <tr key={b.ip}><td className="mono">{b.ip}</td>
                  <td className="max-w-[32ch]">{b.incidentId ? <Link className="textlink" to={`/admin/security/incidents/${b.incidentId}`}>#{b.incidentNumber}</Link> : null} {b.reason}<span className="block text-xs text-ink-faint">by {b.createdBy}</span></td>
                  <td className="whitespace-nowrap">{b.expiresAt ? dateTime(b.expiresAt) : "Until lifted"}</td>
                  <td>{canEdit && <button className="btn btn-quiet" onClick={async () => { await del(`/api/admin/security/blocked/${encodeURIComponent(b.ip)}`); blocked.reload(); }}>Lift</button>}</td></tr>
              ))}</tbody></table>
          )}
        </Section>
      </div>

      {adding === "RECEIVER" ? <AddReceiver onClose={() => setAdding(null)} onSaved={() => { setAdding(null); reload(); }} />
        : adding && <AddDestination kind={adding} onClose={() => setAdding(null)} onSaved={() => { setAdding(null); reload(); }} />}
    </>
  );
}

function AddDestination({ kind, onClose, onSaved }: { kind: "SPLUNK_HEC" | "WEBHOOK"; onClose: () => void; onSaved: () => void }) {
  const splunk = kind === "SPLUNK_HEC";
  const [f, setF] = useState({ name: splunk ? "Splunk" : "", url: "", secret: "", splunkIndex: splunk ? "identity" : "" });
  const [err, setErr] = useState<string | null>(null);
  return (
    <Modal open title={splunk ? "Connect Splunk" : "Add a webhook"} onClose={onClose}>
      <form className="grid gap-4" onSubmit={async (e) => {
        e.preventDefault();
        try { await post("/api/admin/security/siem", { ...f, kind, enabled: true }); onSaved(); } catch (x) { setErr(x instanceof ApiError ? x.message : "Couldn't save"); }
      }}>
        {splunk && <p className="text-[0.8125rem] text-ink-soft">In Splunk: Settings, Data inputs, HTTP Event Collector, New token. Allow the index below, then paste the token here. The Splunk app in the repository (<span className="mono">integrations/splunk</span>) adds the dashboard and alerts.</p>}
        <label className="field">Name<input className="input" required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></label>
        <label className="field">{splunk ? "HEC URL" : "Endpoint URL"}
          <input className="input" required value={f.url} onChange={(e) => setF({ ...f, url: e.target.value })} placeholder={splunk ? "https://splunk.example.com:8088" : "https://hooks.example.com/janus"} /></label>
        <label className="field">{splunk ? "HEC token" : "Signing secret (32+ characters)"}
          <input className="input" type="password" autoComplete="off" required value={f.secret} onChange={(e) => setF({ ...f, secret: e.target.value })} /></label>
        {splunk && <label className="field">Index (optional)<input className="input" value={f.splunkIndex} onChange={(e) => setF({ ...f, splunkIndex: e.target.value })} /></label>}
        {!splunk && <p className="text-[0.8125rem] text-ink-soft">Each POST carries <span className="mono">X-Janus-Timestamp</span> and <span className="mono">X-Janus-Signature: v1=HMAC-SHA256(secret, timestamp + "." + body)</span>. Reject requests whose signature doesn't match or whose timestamp is more than 5 minutes old.</p>}
        <p className="text-[0.8125rem] text-ink-soft">The token is encrypted at rest and never shown again. Events from now on are sent; earlier ones aren't.</p>
        {err && <ErrorNote message={err} />}
        <div className="flex justify-end gap-2"><button type="button" className="btn btn-quiet" onClick={onClose}>Cancel</button><button className="btn btn-primary">Connect</button></div>
      </form>
    </Modal>
  );
}

function AddReceiver({ onClose, onSaved }: { onClose: () => void; onSaved: () => void }) {
  const [f, setF] = useState({ name: "Rampart", endpoint: "", audience: "" });
  const [err, setErr] = useState<string | null>(null);
  return (
    <Modal open title="Add a Shared Signals receiver" onClose={onClose}>
      <form className="grid gap-4" onSubmit={async (e) => {
        e.preventDefault();
        try { await post("/api/admin/security/receivers", { ...f, enabled: true }); onSaved(); } catch (x) { setErr(x instanceof ApiError ? x.message : "Couldn't save"); }
      }}>
        <label className="field">Name<input className="input" required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></label>
        <label className="field">Push endpoint<input className="input" required value={f.endpoint} onChange={(e) => setF({ ...f, endpoint: e.target.value })} placeholder="https://rampart.example.com/ssf/events" /></label>
        <label className="field">Audience (optional)<input className="input" value={f.audience} onChange={(e) => setF({ ...f, audience: e.target.value })} placeholder="https://rampart.example.com" />
          <span className="font-normal text-ink-faint">What the receiver expects in "aud". For Rampart: its public URL. Defaults to the endpoint.</span></label>
        <p className="text-[0.8125rem] text-ink-soft">Each event is a Security Event Token signed with Janus's OIDC signing key, so the receiver checks it with the same JWKS it uses for ID tokens.</p>
        {err && <ErrorNote message={err} />}
        <div className="flex justify-end gap-2"><button type="button" className="btn btn-quiet" onClick={onClose}>Cancel</button><button className="btn btn-primary">Add</button></div>
      </form>
    </Modal>
  );
}
