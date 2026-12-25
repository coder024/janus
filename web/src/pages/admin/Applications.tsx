import { useState } from "react";
import { Link, useNavigate } from "react-router";
import { Plus } from "lucide-react";
import { ApiError, get, post, type Application } from "../../lib/api";
import { useLoad } from "../../lib/useLoad";
import { useSession } from "../../lib/session";
import { Empty, ErrorNote, Loading, Modal, PageHeader, Tag } from "../../components/ui";

export function Applications() {
  const { data, error } = useLoad(() => get<Application[]>("/api/admin/applications"));
  const { me } = useSession();
  const [adding, setAdding] = useState(false);
  return (
    <>
      <PageHeader title="Applications" intro="Apps people sign in to through Janus. Each has its own access levels, owner, sign-in settings and, optionally, provisioning."
                  actions={me?.consoleRole === "ADMIN" && <button className="btn btn-primary" onClick={() => setAdding(true)}><Plus className="size-4" aria-hidden /> Add application</button>} />
      <ErrorNote message={error} />
      {!data ? <Loading /> : data.length === 0 ? <div className="sheet"><Empty title="No applications yet" /></div> : (
        <ul className="grid gap-3 md:grid-cols-2">
          {data.map((a) => (
            <li key={a.id}>
              <Link to={`/admin/applications/${a.id}`} className="sheet flex h-full flex-col px-4 py-4 hover:border-verdigris">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-center gap-3">
                    <span className="grid size-10 place-items-center rounded-md bg-verdigris-wash text-lg font-bold text-verdigris-deep" aria-hidden>{a.name[0]}</span>
                    <div><p className="font-semibold">{a.name}</p><p className="text-sm text-ink-soft">Owner: {a.ownerName ?? "nobody"}</p></div>
                  </div>
                  {a.sensitivity === "HIGH" && <Tag tone="warn">High sensitivity</Tag>}
                </div>
                {a.description && <p className="mt-3 text-sm text-ink-soft">{a.description}</p>}
                <p className="mt-auto pt-3 text-sm text-ink-faint">{a.assigned} {a.assigned === 1 ? "person" : "people"} · {a.clientId ? "single sign-on" : "no sign-in configured"}{a.provisioning ? " · SCIM provisioning" : ""}</p>
              </Link>
            </li>
          ))}
        </ul>
      )}
      <AddApp open={adding} onClose={() => setAdding(false)} />
    </>
  );
}

function AddApp({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [f, setF] = useState({ name: "", description: "", launchUrl: "", sensitivity: "NORMAL" });
  const [error, setError] = useState<string | null>(null);
  const navigate = useNavigate();
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    try { const a = await post<Application>("/api/admin/applications", f); onClose(); navigate(`/admin/applications/${a.id}`); }
    catch (err) { setError(err instanceof ApiError ? err.problem.detail : "Couldn't add it."); }
  }
  return (
    <Modal open={open} title="Add an application" onClose={onClose}>
      <form onSubmit={submit} className="grid gap-3.5">
        <label className="field">Name<input required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></label>
        <label className="field">What it's for<input value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></label>
        <label className="field">Launch URL<input type="url" placeholder="https://" value={f.launchUrl} onChange={(e) => setF({ ...f, launchUrl: e.target.value })} /><span className="hint">Where My Access sends people when they open it</span></label>
        <label className="field">Sensitivity<select value={f.sensitivity} onChange={(e) => setF({ ...f, sensitivity: e.target.value })}>
          <option value="NORMAL">Normal</option><option value="HIGH">High: money, source code, personal data</option></select></label>
        <ErrorNote message={error} />
        <div className="flex justify-end gap-2"><button type="button" className="btn btn-quiet" onClick={onClose}>Cancel</button><button className="btn btn-primary">Add</button></div>
      </form>
    </Modal>
  );
}
