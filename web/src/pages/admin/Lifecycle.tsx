import { useState } from "react";
import { Plus, Upload } from "lucide-react";
import { ApiError, get, post, put, upload, type Entitlement } from "../../lib/api";
import { useLoad } from "../../lib/useLoad";
import { dateTime, plural } from "../../lib/format";
import { useSession } from "../../lib/session";
import { Copyable, Empty, ErrorNote, Loading, Modal, Notice, PageHeader, Section, Tag } from "../../components/ui";

type Change = { line: number; employeeId: string; username: string; name: string; action: string; changes: Record<string, string>; error: string | null };
type Preview = { changes: Change[]; joiners: number; movers: number; leavers: number; unchanged: number; errors: number };
type Run = { id: string; joiners: number; movers: number; leavers: number; unchanged: number; errors: Change[]; activationLinks: Record<string, string>; activationEmailed: number };
type RunSummary = { id: string; fileName: string; joiners: number; movers: number; leavers: number; unchanged: number; errors: number; runBy: string; at: string };
type Condition = { attribute: string; operator: string; values: string[] };
type Rule = { id: string; name: string; description: string | null; conditions: Condition[]; enabled: boolean; entitlementIds: string[]; entitlementNames: string[] };

export function Lifecycle() {
  const { me } = useSession();
  const admin = me?.consoleRole === "ADMIN";
  return (
    <>
      <PageHeader title="Lifecycle" intro="Joiners, movers and leavers. Your HR system says who works here; birthright rules decide what access each role gets on day one, and take it away when someone moves or leaves." />
      <HrImportPanel admin={admin} />
      <RulesPanel admin={admin} />
    </>
  );
}

const actionTag: Record<string, React.ReactNode> = {
  JOIN: <Tag tone="ok">Joiner</Tag>, MOVE: <Tag tone="info">Mover</Tag>, LEAVE: <Tag tone="warn">Leaver</Tag>,
  UNCHANGED: <Tag tone="muted">No change</Tag>, ERROR: <Tag tone="bad">Error</Tag>,
};

function HrImportPanel({ admin }: { admin: boolean }) {
  const runs = useLoad(() => get<RunSummary[]>("/api/admin/hr-import/runs"));
  const [file, setFile] = useState<File | null>(null);
  const [full, setFull] = useState(false);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [result, setResult] = useState<Run | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const form = () => { const f = new FormData(); f.append("file", file!); return f; };

  async function doPreview(f: File) {
    setFile(f); setResult(null); setError(null); setPreview(null);
    const fd = new FormData(); fd.append("file", f);
    try { setPreview(await upload<Preview>(`/api/admin/hr-import/preview?fullFile=${full}`, fd)); }
    catch (e) { setError(e instanceof ApiError ? e.problem.detail : "Couldn't read the file."); }
  }
  async function apply() {
    setBusy(true); setError(null);
    try { setResult(await upload<Run>(`/api/admin/hr-import/apply?fullFile=${full}`, form())); setPreview(null); runs.reload(); }
    catch (e) { setError(e instanceof ApiError ? e.problem.detail : "Import failed."); }
    finally { setBusy(false); }
  }
  const shown = preview?.changes.filter((c) => c.action !== "UNCHANGED") ?? [];

  return (
    <Section title="Import from HR" aside={<a href="/samples/hr-export.csv" className="text-sm font-semibold text-verdigris hover:underline" download>Sample file</a>}>
      <div className="grid gap-4 px-4 py-4">
        <p className="text-sm text-ink-soft">Upload an export from your HR system (CSV). You'll see every joiner, mover and leaver before anything changes.
          Columns: <code className="mono">employee_id, email, first_name, last_name, department, title, location, employee_type, manager_employee_id, status, start_date, end_date</code>.</p>
        {admin && (
          <div className="flex flex-wrap items-center gap-4">
            <label className="btn btn-quiet cursor-pointer"><Upload className="size-4" aria-hidden /> Choose file
              <input type="file" accept=".csv,text/csv" className="sr-only" onChange={(e) => e.target.files?.[0] && doPreview(e.target.files[0])} /></label>
            <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={full} onChange={(e) => setFull(e.target.checked)} />
              Full export: people from HR missing from this file have left</label>
          </div>
        )}
        <ErrorNote message={error} />
        {preview && (
          <div className="grid gap-3">
            <p className="font-semibold">{file?.name}: {plural(preview.joiners, "joiner")}, {plural(preview.movers, "mover")}, {plural(preview.leavers, "leaver")}, {preview.unchanged} unchanged{preview.errors > 0 && <span className="text-bad">, {plural(preview.errors, "error")}</span>}</p>
            {shown.length > 0 && (
              <div className="overflow-x-auto rounded-md border border-rule"><table className="table">
                <thead><tr><th>Line</th><th>Person</th><th>Change</th><th>Details</th></tr></thead>
                <tbody>{shown.map((c, i) => (
                  <tr key={i}><td className="num text-ink-faint">{c.line || "-"}</td><td className="font-medium">{c.name}<span className="block text-xs font-normal text-ink-faint">{c.username}</span></td>
                    <td>{actionTag[c.action]}</td>
                    <td className="text-sm">{c.error ? <span className="text-bad">{c.error}</span> : Object.entries(c.changes).map(([k, v]) => <span key={k} className="block"><span className="text-ink-soft">{k}:</span> {v}</span>)}</td></tr>
                ))}</tbody>
              </table></div>
            )}
            <Notice tone="warn">Leavers lose all access immediately and are signed out everywhere. Rows with errors are skipped.</Notice>
            <div className="flex gap-2"><button className="btn btn-primary" disabled={busy || preview.joiners + preview.movers + preview.leavers === 0} onClick={apply}>{busy ? "Applying" : "Apply changes"}</button>
              <button className="btn btn-quiet" onClick={() => setPreview(null)}>Cancel</button></div>
          </div>
        )}
        {result && (
          <div className="grid gap-3">
            <Notice tone="ok">Done: {plural(result.joiners, "joiner")}, {plural(result.movers, "mover")}, {plural(result.leavers, "leaver")}.{result.errors.length > 0 && ` ${plural(result.errors.length, "row")} skipped.`}</Notice>
            {result.activationEmailed > 0 && <p className="text-sm text-ink-soft">{plural(result.activationEmailed, "new joiner")} got an email with a link to set their password.</p>}
            {Object.keys(result.activationLinks).length > 0 && (
              <div className="grid gap-2"><p className="text-sm font-semibold">Activation links for new joiners (each works once, for 7 days)</p>
                {Object.entries(result.activationLinks).map(([u, l]) => <div key={u} className="grid gap-1 text-sm sm:grid-cols-[14rem_1fr]"><span>{u}</span><Copyable value={l} label={`activation link for ${u}`} /></div>)}</div>
            )}
          </div>
        )}
        {runs.data && runs.data.length > 0 && (
          <details className="text-sm"><summary className="cursor-pointer font-semibold text-ink-soft">Previous imports</summary>
            <table className="table mt-2"><thead><tr><th>When</th><th>File</th><th>By</th><th className="r">Joined</th><th className="r">Moved</th><th className="r">Left</th><th className="r">Errors</th></tr></thead>
              <tbody>{runs.data.map((r) => <tr key={r.id}><td>{dateTime(r.at)}</td><td>{r.fileName}</td><td>{r.runBy}</td><td className="r num">{r.joiners}</td><td className="r num">{r.movers}</td><td className="r num">{r.leavers}</td><td className="r num">{r.errors}</td></tr>)}</tbody></table>
          </details>
        )}
      </div>
    </Section>
  );
}

const attrLabel: Record<string, string> = { department: "Department", title: "Job title", location: "Location", employeeType: "Type" };
const opLabel: Record<string, string> = { EQUALS: "is", IN: "is one of", NOT_EQUALS: "is not", STARTS_WITH: "starts with" };

function RulesPanel({ admin }: { admin: boolean }) {
  const rules = useLoad(() => get<Rule[]>("/api/admin/rules"));
  const [editing, setEditing] = useState<Rule | "new" | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  async function applyAll() {
    const r = await post<{ granted: number; revoked: number; skipped: string[] }>("/api/admin/rules/apply");
    setMsg(`Rules re-applied: ${plural(r.granted, "grant")} added, ${r.revoked} removed${r.skipped.length ? `, ${r.skipped.length} skipped by separation-of-duties policies` : ""}.`);
  }
  return (
    <Section title="Birthright rules" className="mt-6" aside={admin && <div className="flex gap-2">
      <button className="btn btn-quiet btn-sm" onClick={applyAll}>Re-apply to everyone</button>
      <button className="btn btn-primary btn-sm" onClick={() => setEditing("new")}><Plus className="size-4" aria-hidden /> Add rule</button></div>}>
      {msg && <div className="px-4 pt-3"><Notice tone="ok">{msg}</Notice></div>}
      {!rules.data ? <Loading /> : rules.data.length === 0 ? <Empty title="No rules yet">Rules give everyone in a role the access they need, automatically.</Empty> : (
        <ul className="divide-y divide-rule-soft">
          {rules.data.map((r) => (
            <li key={r.id} className="grid gap-2 px-4 py-3.5 md:grid-cols-[minmax(0,1fr)_minmax(0,1.2fr)_auto] md:items-start">
              <div><p className="font-semibold">{r.name} {!r.enabled && <Tag tone="muted">Off</Tag>}</p><p className="text-sm text-ink-soft">{r.description}</p></div>
              <div className="text-sm">
                <p><span className="text-ink-soft">When </span>{r.conditions.map((c, i) => <span key={i}>{i > 0 && <span className="text-ink-soft"> and </span>}{attrLabel[c.attribute]} {opLabel[c.operator]} <strong>{c.values.join(", ")}</strong></span>)}</p>
                <p className="mt-1"><span className="text-ink-soft">give </span>{r.entitlementNames.join(" · ")}</p>
              </div>
              {admin && <button className="text-sm font-semibold text-verdigris hover:underline" onClick={() => setEditing(r)}>Edit</button>}
            </li>
          ))}
        </ul>
      )}
      {editing && <RuleEditor rule={editing === "new" ? null : editing} onClose={() => setEditing(null)} onSaved={() => { setEditing(null); rules.reload(); }} />}
    </Section>
  );
}

function RuleEditor({ rule, onClose, onSaved }: { rule: Rule | null; onClose: () => void; onSaved: () => void }) {
  const ents = useLoad(() => get<Entitlement[]>("/api/admin/entitlements"));
  const [name, setName] = useState(rule?.name ?? "");
  const [description, setDescription] = useState(rule?.description ?? "");
  const [enabled, setEnabled] = useState(rule?.enabled ?? true);
  const [conds, setConds] = useState<Condition[]>(rule?.conditions ?? [{ attribute: "department", operator: "EQUALS", values: [""] }]);
  const [selected, setSelected] = useState<string[]>(rule?.entitlementIds ?? []);
  const [count, setCount] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const update = (i: number, c: Partial<Condition>) => setConds(conds.map((x, j) => (j === i ? { ...x, ...c } : x)));
  const clean = () => conds.map((c) => ({ ...c, values: c.values.join(",").split(",").map((v) => v.trim()).filter(Boolean) }));

  async function check() {
    try { setCount((await post<{ count: number }>("/api/admin/rules/preview", { conditions: clean() })).count); setError(null); }
    catch (e) { setError(e instanceof ApiError ? e.problem.detail : "Couldn't check."); }
  }
  async function save(e: React.FormEvent) {
    e.preventDefault();
    const body = { name, description, enabled, conditions: clean(), entitlementIds: selected };
    try { rule ? await put(`/api/admin/rules/${rule.id}`, body) : await post("/api/admin/rules", body); onSaved(); }
    catch (err) { setError(err instanceof ApiError ? err.problem.detail : "Couldn't save."); }
  }
  return (
    <Modal open title={rule ? "Edit rule" : "New birthright rule"} onClose={onClose} wide>
      <form onSubmit={save} className="grid gap-4">
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="field">Name<input required value={name} onChange={(e) => setName(e.target.value)} /></label>
          <label className="field">Description<input value={description} onChange={(e) => setDescription(e.target.value)} /></label>
        </div>
        <fieldset className="grid gap-2"><legend className="mb-1 text-sm font-semibold text-ink-soft">People who match all of these</legend>
          {conds.map((c, i) => (
            <div key={i} className="grid gap-2 sm:grid-cols-[9rem_9rem_1fr_auto]">
              <select aria-label="Attribute" className="h-[2.375rem] rounded-md border border-rule px-2" value={c.attribute} onChange={(e) => update(i, { attribute: e.target.value })}>
                {Object.entries(attrLabel).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
              <select aria-label="Operator" className="h-[2.375rem] rounded-md border border-rule px-2" value={c.operator} onChange={(e) => update(i, { operator: e.target.value })}>
                {Object.entries(opLabel).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
              <input aria-label="Values, comma separated" className="h-[2.375rem] rounded-md border border-rule px-2" placeholder="Engineering, Data" value={c.values.join(", ")}
                     onChange={(e) => update(i, { values: [e.target.value] })} />
              <button type="button" className="text-sm text-bad" onClick={() => setConds(conds.filter((_, j) => j !== i))} disabled={conds.length === 1}>Remove</button>
            </div>
          ))}
          <div className="flex items-center gap-4"><button type="button" className="text-sm font-semibold text-verdigris" onClick={() => setConds([...conds, { attribute: "title", operator: "EQUALS", values: [""] }])}>Add condition</button>
            <button type="button" className="text-sm font-semibold text-verdigris" onClick={check}>How many people match?</button>{count !== null && <span className="text-sm">{plural(count, "active person", "active people")}</span>}</div>
        </fieldset>
        <fieldset><legend className="mb-1 text-sm font-semibold text-ink-soft">Get this access</legend>
          <div className="grid max-h-56 gap-1 overflow-y-auto rounded-md border border-rule px-3 py-2 sm:grid-cols-2">
            {ents.data?.map((e) => (
              <label key={e.id} className="flex items-center gap-2 text-sm"><input type="checkbox" checked={selected.includes(e.id)}
                onChange={(ev) => setSelected(ev.target.checked ? [...selected, e.id] : selected.filter((x) => x !== e.id))} /> {e.appName}: {e.name}</label>
            ))}
          </div>
        </fieldset>
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> Rule is on</label>
        <Notice>Saving doesn't change anyone's access yet. Use "Re-apply to everyone" when you're ready; joiners and movers get it automatically.</Notice>
        <ErrorNote message={error} />
        <div className="flex justify-end gap-2"><button type="button" className="btn btn-quiet" onClick={onClose}>Cancel</button><button className="btn btn-primary">Save rule</button></div>
      </form>
    </Modal>
  );
}
