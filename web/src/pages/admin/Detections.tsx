import { useState } from "react";
import { Play } from "lucide-react";
import { ApiError, get, post, put } from "../../lib/api";
import { useLoad } from "../../lib/useLoad";
import { useSession } from "../../lib/session";
import { ACTION, SOURCE, minutes, type Action, type Rule, type Severity } from "../../lib/security";
import { ErrorNote, Loading, Modal, Notice, PageHeader, Section, Tag } from "../../components/ui";
import { SeverityTag, Technique } from "../../components/security";

type Data = { rules: Rule[]; units: Record<string, string> };

/** Which response actions make sense for what each rule is about. */
const APPLIES: Record<Rule["source"], Action[]> = {
  SIGN_IN: ["REVOKE_SESSIONS", "SUSPEND_IDENTITY", "BLOCK_IP"],
  GOVERNANCE: ["REVOKE_SESSIONS", "SUSPEND_IDENTITY"],
  WORKLOAD: ["SUSPEND_WORKLOAD", "BLOCK_IP"],
  VAULT: ["REVOKE_SESSIONS", "SUSPEND_IDENTITY"],
};

const unit = (u: string | undefined, n: number) => { const [one, many] = (u ?? "|").split("|"); return n === 1 ? one : many; };

export function Detections() {
  const { me } = useSession();
  const canEdit = me?.consoleRole === "ADMIN";
  const { data, error, reload } = useLoad(() => get<Data>("/api/admin/security/detections"));
  const [editing, setEditing] = useState<Rule | null>(null);
  const [scan, setScan] = useState<string | null>(null);
  if (error) return <ErrorNote message={error} />;
  if (!data) return <Loading />;
  const groups = Object.keys(SOURCE) as Rule["source"][];
  return (
    <>
      <PageHeader title="Detections" crumbs={[{ to: "/admin/security", label: "Threat overview" }]}
                  intro="Rules that run every 30 seconds over sign-ins, access changes, workload tokens and Rampart's vault activity. Each maps to a MITRE ATT&CK technique and can respond on its own."
                  actions={canEdit && <button className="btn btn-quiet" onClick={async () => {
                    const r = await post<{ alerts: number }>("/api/admin/security/detections/scan");
                    setScan(r.alerts ? `Raised ${r.alerts} new alert${r.alerts === 1 ? "" : "s"}.` : "Nothing new.");
                    reload();
                  }}><Play className="size-4" aria-hidden /> Run now</button>} />
      {scan && <div className="mb-4"><Notice tone="ok">{scan}</Notice></div>}
      <div className="grid gap-5">
        {groups.map((g) => (
          <Section key={g} title={SOURCE[g]}>
            <div className="overflow-x-auto"><table className="table">
              <thead><tr><th>Detection</th><th>Technique</th><th>Severity</th><th>Fires at</th><th>Responds by</th><th className="text-right">Alerts, 7 days</th><th>On</th></tr></thead>
              <tbody>{data.rules.filter((r) => r.source === g).map((r) => (
                <tr key={r.key} className={r.enabled ? "" : "text-ink-faint"}>
                  <td className="max-w-[46ch]"><p className="font-semibold">{canEdit ? <button className="text-left hover:underline" onClick={() => setEditing(r)}>{r.name}</button> : r.name}</p>
                    <p className="text-[0.8125rem] text-ink-soft">{r.description}</p></td>
                  <td>{r.mitreTechnique && <><Technique id={r.mitreTechnique} name={r.mitreName} /><span className="block text-xs text-ink-faint">{r.mitreTactic}</span></>}</td>
                  <td><SeverityTag severity={r.severity} /></td>
                  <td className="whitespace-nowrap">{r.threshold.toLocaleString("en-IN")} {unit(data.units[r.key], r.threshold)}<span className="block text-xs text-ink-faint">within {minutes(r.windowMinutes)}</span></td>
                  <td>{r.autoResponse.length === 0 ? <span className="text-ink-faint">Alert only</span>
                    : <span className="grid gap-1">{r.autoResponse.map((a) => <span key={a} className="text-[0.8125rem]">{ACTION[a].label}</span>)}</span>}</td>
                  <td className="num text-right">{r.alerts7d}</td>
                  <td>{r.enabled ? <Tag tone="ok">On</Tag> : <Tag tone="muted">Off</Tag>}</td>
                </tr>
              ))}</tbody>
            </table></div>
          </Section>
        ))}
      </div>
      {editing && <EditRule rule={editing} unit={unit(data.units[editing.key], 2)} onClose={() => setEditing(null)} onSaved={() => { setEditing(null); reload(); }} />}
    </>
  );
}

function EditRule({ rule, unit, onClose, onSaved }: { rule: Rule; unit: string; onClose: () => void; onSaved: () => void }) {
  const [f, setF] = useState({ enabled: rule.enabled, severity: rule.severity, threshold: rule.threshold, windowMinutes: rule.windowMinutes, autoResponse: rule.autoResponse });
  const [err, setErr] = useState<string | null>(null);
  const toggle = (a: Action) => setF({ ...f, autoResponse: f.autoResponse.includes(a) ? f.autoResponse.filter((x) => x !== a) : [...f.autoResponse, a] });
  return (
    <Modal open title={rule.name} onClose={onClose}>
      <form className="grid gap-4" onSubmit={async (e) => {
        e.preventDefault();
        try { await put(`/api/admin/security/detections/${rule.key}`, f); onSaved(); } catch (x) { setErr(x instanceof ApiError ? x.message : "Couldn't save"); }
      }}>
        <p className="text-[0.8125rem] text-ink-soft">{rule.description}</p>
        <label className="flex items-center gap-2 text-sm font-semibold"><input type="checkbox" checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.target.checked })} /> Detection on</label>
        <div className="grid gap-4 sm:grid-cols-3">
          <label className="field">Severity
            <select className="input" value={f.severity} onChange={(e) => setF({ ...f, severity: e.target.value as Severity })}>
              <option value="LOW">Low</option><option value="MEDIUM">Medium</option><option value="HIGH">High</option><option value="CRITICAL">Critical</option>
            </select></label>
          <label className="field">Fires at ({unit})
            <input className="input" type="number" min={1} value={f.threshold} onChange={(e) => setF({ ...f, threshold: Number(e.target.value) })} /></label>
          <label className="field">Within (minutes)
            <input className="input" type="number" min={1} max={129600} value={f.windowMinutes} onChange={(e) => setF({ ...f, windowMinutes: Number(e.target.value) })} /></label>
        </div>
        <fieldset className="grid gap-2"><legend className="mb-1 text-[0.78rem] font-semibold text-ink-soft">Respond automatically</legend>
          {APPLIES[rule.source].map((a) => (
            <label key={a} className="flex items-start gap-2 text-sm"><input className="mt-1" type="checkbox" checked={f.autoResponse.includes(a)} onChange={() => toggle(a)} />
              <span><span className="font-semibold">{ACTION[a].label}</span><span className="block text-[0.8125rem] text-ink-soft">{ACTION[a].explain}</span></span></label>
          ))}
        </fieldset>
        <p className="text-[0.8125rem] text-ink-soft">Automatic responses never block a trusted network, and never suspend the last administrator.</p>
        {err && <ErrorNote message={err} />}
        <div className="flex justify-end gap-2"><button type="button" className="btn btn-quiet" onClick={onClose}>Cancel</button><button className="btn btn-primary">Save</button></div>
      </form>
    </Modal>
  );
}
