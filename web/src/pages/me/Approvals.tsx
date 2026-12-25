import { useState } from "react";
import { AlertTriangle } from "lucide-react";
import { ApiError, get, post, type AccessRequest } from "../../lib/api";
import { useLoad } from "../../lib/useLoad";
import { ago } from "../../lib/format";
import { Empty, ErrorNote, Loading, PageHeader, RiskTag } from "../../components/ui";

export function Approvals() {
  const { data, error, reload } = useLoad(() => get<AccessRequest[]>("/api/me/approvals"));
  return (
    <>
      <PageHeader title="Approvals" intro="Access requests waiting for your decision. Approving grants the access straight away, or passes it to the next approver." />
      <ErrorNote message={error} />
      {!data ? <Loading /> : data.length === 0 ? <div className="sheet"><Empty title="Nothing waiting for you">New requests from your team appear here.</Empty></div> : (
        <div className="grid gap-4">{data.map((r) => <ApprovalCard key={r.id} r={r} onDone={reload} />)}</div>
      )}
    </>
  );
}

function ApprovalCard({ r, onDone }: { r: AccessRequest; onDone: () => void }) {
  const [comment, setComment] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const step = r.approvals.find((a) => !a.decision);
  async function decide(approve: boolean) {
    setBusy(true); setError(null);
    try { await post(`/api/me/approvals/${r.id}`, { approve, comment: comment || null }); onDone(); }
    catch (e) { setError(e instanceof ApiError ? e.problem.detail : "Couldn't save your decision."); }
    finally { setBusy(false); }
  }
  return (
    <article className="sheet px-5 py-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="font-semibold">{r.beneficiaryName} wants {r.entitlementName} in {r.appName}</h2>
          <p className="mt-0.5 text-sm text-ink-soft">{r.beneficiaryUsername} · asked {ago(r.createdAt)} · {r.durationDays ? `for ${r.durationDays} days` : "with no end date"}
            {step && r.approvals.length > 1 && ` · step ${step.step} of ${r.approvals.length}`}</p>
        </div>
        <RiskTag risk={r.risk} />
      </div>
      <blockquote className="mt-3 border-l-2 border-rule pl-3 leading-relaxed">{r.justification}</blockquote>
      {r.sodWarning && (
        <p className="mt-3 flex items-start gap-2 rounded-md bg-[#fdf6e9] px-3 py-2 text-sm text-warn"><AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden /> {r.sodWarning}</p>
      )}
      <div className="mt-4 grid gap-3 sm:grid-cols-[1fr_auto] sm:items-end">
        <label className="field">Comment <span className="hint">(required to deny)</span>
          <input value={comment} onChange={(e) => setComment(e.target.value)} />
        </label>
        <div className="flex gap-2">
          <button className="btn btn-danger" disabled={busy} onClick={() => decide(false)}>Deny</button>
          <button className="btn btn-primary" disabled={busy} onClick={() => decide(true)}>Approve</button>
        </div>
      </div>
      {error && <div className="mt-3"><ErrorNote message={error} /></div>}
    </article>
  );
}
