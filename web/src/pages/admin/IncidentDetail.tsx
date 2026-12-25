import { useState } from "react";
import { Link, useParams } from "react-router";
import { Ban, Bell, CircleCheck, Gavel, LogOut, MessageSquare, ScanSearch, ShieldCheck, UserRoundCheck, UserX, Bot, Zap } from "lucide-react";
import { ApiError, get, post } from "../../lib/api";
import { useLoad } from "../../lib/useLoad";
import { ago, dateTime, title } from "../../lib/format";
import { useSession } from "../../lib/session";
import { ACTION, RESOLUTION, type Action, type IncidentDetail as D, type TimelineEvent } from "../../lib/security";
import { ErrorNote, Loading, Modal, Notice, PageHeader, Section, Tag } from "../../components/ui";
import { Evidence, IncidentStatusTag, SeverityTag, Technique } from "../../components/security";

const KIND_ICON: Record<TimelineEvent["kind"], typeof Bell> = { ALERT: Bell, STATUS: CircleCheck, NOTE: MessageSquare, ACTION: Zap, ASSIGN: UserRoundCheck };
const ACTION_ICON: Record<Action, typeof Ban> = { REVOKE_SESSIONS: LogOut, SUSPEND_IDENTITY: UserX, BLOCK_IP: Ban, SUSPEND_WORKLOAD: Bot };

export function IncidentDetail() {
  const { id } = useParams();
  const { me } = useSession();
  const canAct = me?.consoleRole === "ADMIN";
  const { data, error, setData } = useLoad(() => get<D>(`/api/admin/security/incidents/${id}`), [id]);
  const [confirm, setConfirm] = useState<Action | null>(null);
  const [resolving, setResolving] = useState(false);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [note, setNote] = useState("");

  async function run(path: string, body: unknown) {
    setBusy(true);
    setProblem(null);
    try {
      setData(await post<D>(`/api/admin/security/incidents/${id}/${path}`, body));
      return true;
    } catch (e) {
      setProblem(e instanceof ApiError ? e.message : "Something went wrong");
      return false;
    } finally {
      setBusy(false);
    }
  }

  if (error) return <ErrorNote message={error} />;
  if (!data) return <Loading />;
  const i = data.incident;
  const s = data.subject;
  const open = i.status !== "RESOLVED";
  const autoActions = data.timeline.filter((t) => t.kind === "ACTION" && t.actor === "Janus automated response");

  return (
    <>
      <PageHeader crumbs={[{ to: "/admin/security", label: "Threat overview" }, { to: "/admin/security/incidents", label: "Incidents" }]}
                  title={<><span className="mr-2 font-normal text-ink-faint">#{i.number}</span>{i.title}</>}
                  meta={<span className="flex flex-wrap items-center gap-2"><SeverityTag severity={i.severity} /><IncidentStatusTag status={i.status} />
                    {i.resolution && <Tag tone="muted">{RESOLUTION[i.resolution]}</Tag>}
                    <span className="text-[0.8125rem] text-ink-soft">Opened {dateTime(i.openedAt)}{i.assigneeName ? `, with ${i.assigneeName}` : ""}</span>
                    {i.overdue && <Tag tone="bad">Acknowledgement overdue</Tag>}</span>}
                  actions={canAct && open && <>
                    {!i.assigneeId || i.assigneeId !== me?.id ? <button className="btn btn-quiet" disabled={busy} onClick={() => run("assign", {})}>Assign to me</button> : null}
                    {i.status !== "CONTAINED" && i.status !== "NEW" && <button className="btn btn-quiet" disabled={busy} onClick={() => run("status", { status: "CONTAINED" })}>Mark contained</button>}
                    <button className="btn btn-primary" disabled={busy} onClick={() => setResolving(true)}><Gavel className="size-4" aria-hidden /> Resolve</button>
                  </>} />
      {problem && <div className="mb-4"><ErrorNote message={problem} /></div>}

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1.6fr)_minmax(19rem,1fr)]">
        <div className="grid content-start gap-5">
          <Section title="Alerts" description="What the detections saw, with the evidence">
            <ul className="divide-y divide-rule-soft">{data.alerts.map((a) => (
              <li key={a.id} className="px-4 py-3.5">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityTag severity={a.severity} />
                  <p className="font-semibold">{a.ruleName}</p>
                  {a.mitreTechnique && <Technique id={a.mitreTechnique} name={a.mitreName} />}
                  {a.mitreTactic && <span className="text-xs text-ink-faint">{a.mitreTactic}</span>}
                  <span className="ml-auto text-xs text-ink-faint">{dateTime(a.at)}</span>
                </div>
                <p className="mt-1.5">{a.summary}</p>
                <Evidence data={a.evidence} />
              </li>
            ))}</ul>
          </Section>

          <Section title="Timeline">
            <ol className="px-4 py-3">{data.timeline.map((t) => {
              const Icon = KIND_ICON[t.kind];
              return (
                <li key={t.id} className="relative grid grid-cols-[1.75rem_1fr] gap-2 pb-3 last:pb-0">
                  <span className={`mt-0.5 flex size-6 items-center justify-center rounded-full ${t.kind === "ACTION" ? "bg-verdigris-wash text-verdigris-deep" : t.kind === "ALERT" ? "bg-[#fbeceb] text-bad" : "bg-rule-soft text-ink-soft"}`}>
                    <Icon className="size-3.5" aria-hidden /></span>
                  <div className="min-w-0">
                    <p className={t.kind === "NOTE" ? "whitespace-pre-wrap rounded-md bg-head px-3 py-2" : ""}>{t.text}</p>
                    <p className="text-xs text-ink-faint">{t.actor}, {dateTime(t.at)}</p>
                  </div>
                </li>
              );
            })}</ol>
            {canAct && open && (
              <form className="flex gap-2 border-t border-rule-soft px-4 py-3" onSubmit={async (e) => { e.preventDefault(); if (await run("notes", { text: note })) setNote(""); }}>
                <label className="sr-only" htmlFor="note">Add a note</label>
                <input id="note" className="input flex-1" value={note} onChange={(e) => setNote(e.target.value)} placeholder="What you checked, who you spoke to, what you found" />
                <button className="btn btn-quiet" disabled={busy || !note.trim()}>Add note</button>
              </form>
            )}
          </Section>
        </div>

        <div className="grid content-start gap-5">
          <Section title={i.subjectType === "IDENTITY" ? "Person" : i.subjectType === "WORKLOAD" ? "Workload" : i.subjectType === "IP" ? "IP address" : "Account"}>
            <div className="px-4 py-3">
              {i.subjectType === "IDENTITY" && s.identityId ? <>
                <p className="font-semibold"><Link className="hover:underline" to={`/admin/identities/${s.identityId}`}>{String(s.displayName)}</Link></p>
                <p className="text-[0.8125rem] text-ink-soft">{String(s.username)}</p>
                <dl className="mt-3 grid grid-cols-[7rem_1fr] gap-y-1.5 text-[0.8125rem]">
                  <dt className="text-ink-faint">Job</dt><dd>{[s.title, s.department].filter(Boolean).join(", ") || "-"}</dd>
                  <dt className="text-ink-faint">Status</dt><dd>{title(String(s.status))}</dd>
                  <dt className="text-ink-faint">Sign-in risk</dt><dd>{s.risk === "HIGH" ? <Tag tone="bad">High</Tag> : s.risk === "MEDIUM" ? <Tag tone="warn">Medium</Tag> : <Tag tone="muted">Low</Tag>}</dd>
                  <dt className="text-ink-faint">Console role</dt><dd>{title(String(s.consoleRole))}</dd>
                  <dt className="text-ink-faint">MFA</dt><dd>{s.mfaEnrolled ? "Enrolled" : "Not enrolled"}</dd>
                  <dt className="text-ink-faint">Last sign-in</dt><dd>{ago(s.lastLoginAt as string | null)}</dd>
                  {Boolean(s.ip) && <><dt className="text-ink-faint">Address</dt><dd className="mono">{String(s.ip)}{s.ipBlocked ? " (blocked)" : ""}</dd></>}
                </dl>
              </> : i.subjectType === "WORKLOAD" && s.workloadId ? <>
                <p className="font-semibold"><Link className="hover:underline" to={`/admin/workloads/${s.workloadId}`}>{String(s.workloadName)}</Link></p>
                <dl className="mt-3 grid grid-cols-[7rem_1fr] gap-y-1.5 text-[0.8125rem]">
                  <dt className="text-ink-faint">Kind</dt><dd>{({ AI_AGENT: "AI agent", SERVICE: "Service account", INTEGRATION: "Integration" } as Record<string, string>)[String(s.kind)] ?? String(s.kind)}</dd>
                  <dt className="text-ink-faint">Owner</dt><dd>{String(s.owner)}</dd>
                  <dt className="text-ink-faint">Status</dt><dd>{title(String(s.status))}</dd>
                  {Boolean(s.ip) && <><dt className="text-ink-faint">Address</dt><dd className="mono">{String(s.ip)}{s.ipBlocked ? " (blocked)" : ""}</dd></>}
                </dl>
              </> : <>
                <p className="mono font-semibold">{i.subjectName}</p>
                {i.subjectType === "IP" && <p className="mt-1 text-[0.8125rem] text-ink-soft">{s.ipBlocked ? "Blocked at sign-in and the token endpoint." : "Not blocked."}</p>}
                {i.subjectType === "ACCOUNT" && <p className="mt-1 text-[0.8125rem] text-ink-soft">Not a person in Janus: a username nobody has, or an account in another system.</p>}
              </>}
            </div>
          </Section>

          {data.availableActions.length > 0 && (
            <Section title="Respond" description={canAct ? "Each action is recorded here and in the audit trail" : "Administrators can take these actions"}>
              <ul className="divide-y divide-rule-soft">{data.availableActions.map((a) => {
                const Icon = ACTION_ICON[a];
                const done = (a === "BLOCK_IP" && s.ipBlocked) || (a === "SUSPEND_IDENTITY" && s.status === "SUSPENDED") || (a === "SUSPEND_WORKLOAD" && s.status === "SUSPENDED");
                return (
                  <li key={a} className="flex items-start gap-3 px-4 py-3">
                    <Icon className="mt-0.5 size-4 shrink-0 text-ink-soft" aria-hidden />
                    <div className="min-w-0 flex-1"><p className="font-semibold">{ACTION[a].label}{a === "BLOCK_IP" && data.blockableIp ? ` ${data.blockableIp}` : ""}</p>
                      <p className="text-[0.8125rem] text-ink-soft">{ACTION[a].explain}</p></div>
                    {done ? <Tag tone="ok">{ACTION[a].done}</Tag>
                      : canAct && <button className="btn btn-quiet shrink-0" disabled={busy} onClick={() => setConfirm(a)}>Do it</button>}
                  </li>
                );
              })}</ul>
            </Section>
          )}

          <Section title="Automatic response">
            <div className="px-4 py-3 text-[0.8125rem]">
              {autoActions.length === 0
                ? <p className="text-ink-soft">None for these detections. <Link className="textlink" to="/admin/security/detections">Choose automatic responses</Link></p>
                : <ul className="grid gap-1.5">{autoActions.map((t) => <li key={t.id} className="flex gap-2"><ShieldCheck className="mt-0.5 size-4 shrink-0 text-verdigris" aria-hidden />{t.text}</li>)}</ul>}
              {i.identityId && open && (
                <p className="mt-3 flex gap-2 border-t border-rule-soft pt-3 text-ink-soft"><ScanSearch className="mt-0.5 size-4 shrink-0" aria-hidden />
                  While this is open, {String(s.displayName ?? "this person")}'s sign-ins count as {i.severity === "MEDIUM" ? "medium" : "high"} risk in Conditional Access, and connected apps have been told.</p>
              )}
            </div>
          </Section>
        </div>
      </div>

      <Modal open={confirm != null} title={confirm ? ACTION[confirm].label : ""} onClose={() => setConfirm(null)}>
        {confirm && <>
          <p>{ACTION[confirm].explain}</p>
          {confirm === "SUSPEND_IDENTITY" && <div className="mt-3"><Notice tone="warn">They'll be locked out of every app until someone resumes them on their page.</Notice></div>}
          <div className="mt-5 flex justify-end gap-2">
            <button className="btn btn-quiet" onClick={() => setConfirm(null)}>Cancel</button>
            <button className="btn btn-primary" disabled={busy} onClick={async () => { if (await run("actions", { action: confirm })) setConfirm(null); }}>{ACTION[confirm].label}</button>
          </div>
        </>}
      </Modal>
      <ResolveDialog open={resolving} onClose={() => setResolving(false)} busy={busy}
                     onResolve={async (resolution, text) => { if (await run("status", { status: "RESOLVED", resolution, note: text })) setResolving(false); }} />
    </>
  );
}

function ResolveDialog({ open, onClose, onResolve, busy }: { open: boolean; onClose: () => void; busy: boolean; onResolve: (r: string, note: string) => void }) {
  const [resolution, setResolution] = useState("");
  const [text, setText] = useState("");
  return (
    <Modal open={open} title="Resolve the incident" onClose={onClose}>
      <form onSubmit={(e) => { e.preventDefault(); onResolve(resolution, text); }} className="grid gap-4">
        <fieldset className="grid gap-2"><legend className="mb-1 text-[0.78rem] font-semibold text-ink-soft">Verdict</legend>
          {Object.entries(RESOLUTION).map(([k, label]) => (
            <label key={k} className="flex items-center gap-2 text-sm"><input type="radio" name="resolution" value={k} checked={resolution === k} onChange={() => setResolution(k)} /> {label}</label>
          ))}
        </fieldset>
        <label className="field">What you found and did
          <textarea className="input min-h-24" value={text} onChange={(e) => setText(e.target.value)} placeholder="Confirmed with Priya on a call; she was travelling. Password reset and passkey added." />
        </label>
        <p className="text-[0.8125rem] text-ink-soft">Resolving lowers the person's risk back to normal and tells connected apps. Blocks and suspensions stay until you lift them.</p>
        <div className="flex justify-end gap-2">
          <button type="button" className="btn btn-quiet" onClick={onClose}>Cancel</button>
          <button className="btn btn-primary" disabled={busy || !resolution || !text.trim()}>Resolve</button>
        </div>
      </form>
    </Modal>
  );
}
