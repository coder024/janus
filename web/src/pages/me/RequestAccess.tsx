import { useMemo, useState } from "react";
import { ApiError, get, post, type AccessRequest, type Entitlement, type Identity } from "../../lib/api";
import { useLoad } from "../../lib/useLoad";
import { date, plural } from "../../lib/format";
import { useSession } from "../../lib/session";
import { Empty, ErrorNote, Loading, Notice, PageHeader, RequestStatus, RiskTag, Section } from "../../components/ui";

const approvalText: Record<string, string> = {
  NONE: "Granted straight away", MANAGER: "Your manager approves", MANAGER_AND_OWNER: "Your manager, then the application owner, approve",
};

export function RequestAccess() {
  const { me } = useSession();
  const catalog = useLoad(() => get<Entitlement[]>("/api/me/catalog"));
  const mine = useLoad(() => get<AccessRequest[]>("/api/me/requests"));
  const team = useLoad(() => (me && me.directReports > 0 ? get<{ identity: Identity }[]>("/api/me/team") : Promise.resolve([])), [me?.id]);
  const [appId, setAppId] = useState("");
  const [entId, setEntId] = useState("");
  const [forWho, setForWho] = useState("");
  const [why, setWhy] = useState("");
  const [days, setDays] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [sent, setSent] = useState<AccessRequest | null>(null);

  const apps = useMemo(() => {
    const m = new Map<string, string>();
    catalog.data?.forEach((e) => m.set(e.appId, e.appName));
    return [...m.entries()];
  }, [catalog.data]);
  const ents = catalog.data?.filter((e) => e.appId === appId) ?? [];
  const ent = ents.find((e) => e.id === entId);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setError(null); setSent(null);
    try {
      const r = await post<AccessRequest>("/api/me/requests", {
        entitlementId: entId, beneficiaryId: forWho || null, justification: why, durationDays: days ? Number(days) : null,
      });
      setSent(r); setWhy(""); setEntId(""); setDays("");
      mine.reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.problem.detail : "Couldn't send the request.");
    } finally {
      setBusy(false);
    }
  }

  async function cancel(id: string) {
    try { await post(`/api/me/requests/${id}/cancel`); mine.reload(); } catch (e) { setError(e instanceof ApiError ? e.problem.detail : "Couldn't cancel."); }
  }

  return (
    <>
      <PageHeader title="Request access" intro="Ask for the access you need. Approvers see your reason, and anything risky or time-limited is removed automatically when it ends." />
      <div className="grid gap-6 lg:grid-cols-[minmax(0,26rem)_1fr]">
        <Section title="New request">
          {!catalog.data ? <Loading /> : (
            <form onSubmit={submit} className="grid gap-4 px-4 py-4">
              {team.data && team.data.length > 0 && (
                <label className="field">For
                  <select value={forWho} onChange={(e) => setForWho(e.target.value)}>
                    <option value="">Myself</option>
                    {team.data.map((t) => <option key={t.identity.id} value={t.identity.id}>{t.identity.displayName}</option>)}
                  </select>
                </label>
              )}
              <label className="field">Application
                <select required value={appId} onChange={(e) => { setAppId(e.target.value); setEntId(""); }}>
                  <option value="">Choose an application</option>
                  {apps.map(([id, name]) => <option key={id} value={id}>{name}</option>)}
                </select>
              </label>
              <label className="field">Access
                <select required value={entId} onChange={(e) => setEntId(e.target.value)} disabled={!appId}>
                  <option value="">Choose access</option>
                  {ents.map((e) => <option key={e.id} value={e.id}>{e.name}</option>)}
                </select>
              </label>
              {ent && (
                <div className="rounded-md bg-rule-soft px-3 py-2.5 text-sm">
                  <div className="flex items-center gap-2"><RiskTag risk={ent.risk} /><span className="text-ink-soft">{approvalText[ent.approval]}</span></div>
                  {ent.description && <p className="mt-1.5 text-ink-soft">{ent.description}</p>}
                  {ent.maxDays && <p className="mt-1.5 text-ink-soft">Granted for at most {ent.maxDays} days.</p>}
                </div>
              )}
              <label className="field">Why do you need it?
                <textarea required minLength={10} rows={3} value={why} onChange={(e) => setWhy(e.target.value)} />
              </label>
              <label className="field">For how long
                <select value={days} onChange={(e) => setDays(e.target.value)}>
                  <option value="">{ent?.maxDays ? `${ent.maxDays} days (the most allowed)` : "Until it's no longer needed"}</option>
                  {[1, 7, 14, 30, 90].filter((d) => !ent?.maxDays || d < ent.maxDays).map((d) => <option key={d} value={d}>{plural(d, "day")}</option>)}
                </select>
              </label>
              <button className="btn btn-primary" disabled={busy || !entId}>{busy ? "Sending" : "Send request"}</button>
              {sent && <Notice tone="ok">{sent.status === "APPROVED" ? `Granted: ${sent.entitlementName} in ${sent.appName}.` : `Sent. Waiting for ${sent.approvals.find((a) => !a.decision)?.approverName}.`}</Notice>}
              {sent?.sodWarning && <Notice tone="warn">{sent.sodWarning}. Your approvers will see this.</Notice>}
              <ErrorNote message={error} />
            </form>
          )}
        </Section>
        <Section title="Your requests">
          {!mine.data ? <Loading /> : mine.data.length === 0 ? <Empty title="No requests yet" /> : (
            <ul className="divide-y divide-rule-soft">
              {mine.data.map((r) => (
                <li key={r.id} className="px-4 py-3.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="font-medium">{r.appName}: {r.entitlementName}{r.beneficiaryId !== me?.id && <span className="text-ink-soft"> for {r.beneficiaryName}</span>}</p>
                    <RequestStatus status={r.status} />
                  </div>
                  <p className="mt-1 text-sm text-ink-soft">{r.justification}</p>
                  <ol className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-ink-faint">
                    <li>Asked {date(r.createdAt)}</li>
                    {r.approvals.map((a) => (
                      <li key={a.step}>{a.kind === "MANAGER" ? "Manager" : "App owner"} {a.approverName}: {a.decision ? a.decision.toLowerCase() : "waiting"}{a.comment ? ` ("${a.comment}")` : ""}</li>
                    ))}
                  </ol>
                  {r.status === "PENDING" && <button className="mt-2 text-sm font-semibold text-verdigris hover:underline" onClick={() => cancel(r.id)}>Cancel request</button>}
                </li>
              ))}
            </ul>
          )}
        </Section>
      </div>
    </>
  );
}
