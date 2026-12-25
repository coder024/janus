import { Link } from "react-router";
import { ArrowUpRight, ClipboardCheck, KeyRound, ShieldCheck } from "lucide-react";
import { ApiError, get, post, type Grant, type Identity } from "../../lib/api";
import { useState } from "react";
import { KIND, type Workload } from "../../lib/workloads";
import { useLoad } from "../../lib/useLoad";
import { ago, date } from "../../lib/format";
import { Empty, ErrorNote, Loading, Notice, PageHeader, RiskTag, Section, SourceLabel } from "../../components/ui";

type App = { id: string; name: string; description: string | null; launchUrl: string | null; roles: string[] };
type HomeData = { identity: Identity; managerName: string | null; apps: App[]; access: Grant[]; approvalsWaiting: number; reviewsWaiting: number; pendingRequests: number };

export function Home() {
  const { data, error } = useLoad(() => get<HomeData>("/api/me"));
  if (error) return <ErrorNote message={error} />;
  if (!data) return <Loading />;
  const { identity: me } = data;
  const todo = [
    data.approvalsWaiting > 0 && { to: "/approvals", icon: ClipboardCheck, text: `${data.approvalsWaiting} access ${data.approvalsWaiting === 1 ? "request needs" : "requests need"} your approval` },
    data.reviewsWaiting > 0 && { to: "/reviews", icon: ShieldCheck, text: `${data.reviewsWaiting} ${data.reviewsWaiting === 1 ? "item" : "items"} to review in access reviews` },
    data.pendingRequests > 0 && { to: "/requests", icon: KeyRound, text: `${data.pendingRequests} of your requests ${data.pendingRequests === 1 ? "is" : "are"} waiting for approval` },
  ].filter(Boolean) as { to: string; icon: typeof KeyRound; text: string }[];

  return (
    <>
      <PageHeader title={`Hello, ${me.givenName ?? me.displayName}`}
                  intro={[me.title, me.department].filter(Boolean).join(", ") + (data.managerName ? `. Reports to ${data.managerName}.` : ".")} />
      {todo.length > 0 && (
        <div className="mb-6 grid gap-2">
          {todo.map((t) => (
            <Link key={t.to} to={t.to} className="sheet flex items-center gap-3 px-4 py-3 font-medium hover:border-verdigris">
              <t.icon className="size-5 text-verdigris" aria-hidden /> {t.text}
            </Link>
          ))}
        </div>
      )}
      {!me.mfaEnrolled && (
        <div className="mb-6"><Notice tone="warn">You haven't set up an authenticator app. Some applications need it. <Link to="/security" className="font-semibold underline">Set it up</Link></Notice></div>
      )}

      <h2 className="mb-3 text-lg font-semibold">Your applications</h2>
      {data.apps.length === 0 ? (
        <div className="sheet"><Empty title="No applications yet" action={<Link to="/requests" className="btn btn-primary">Request access</Link>}>
          Access usually arrives with your role on your first day. If something's missing, ask for it.</Empty></div>
      ) : (
        <ul className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-4">
          {data.apps.map((a) => {
            const body = (
              <>
                <div className="flex items-center gap-3">
                  <span className="grid size-10 shrink-0 place-items-center rounded-lg border border-[#cfe3df] bg-verdigris-wash text-base font-bold text-verdigris-deep" aria-hidden>{a.name[0]}</span>
                  <div className="min-w-0">
                    <p className="truncate font-semibold">{a.name}</p>
                    <p className="truncate text-xs text-ink-faint">{a.roles.join(", ")}</p>
                  </div>
                  {a.launchUrl && <ArrowUpRight className="ml-auto size-4 shrink-0 text-ink-faint group-hover:text-verdigris" aria-hidden />}
                </div>
                {a.description && <p className="mt-3 line-clamp-2 text-[0.8125rem] leading-relaxed text-ink-soft">{a.description}</p>}
              </>
            );
            return (
              <li key={a.id}>
                {a.launchUrl
                  ? <a href={a.launchUrl} aria-label={`Open ${a.name}`} className="sheet group block h-full px-4 py-4 transition-colors hover:border-verdigris">{body}</a>
                  : <div className="sheet h-full px-4 py-4">{body}</div>}
              </li>
            );
          })}
        </ul>
      )}

      <MyWorkloads />

      <Section title="Everything you have access to" className="mt-8">
        <div className="overflow-x-auto">
          <table className="table">
            <thead><tr><th>Application</th><th>Access</th><th>Risk</th><th>How you got it</th><th>Since</th><th>Ends</th></tr></thead>
            <tbody>
              {data.access.map((g) => (
                <tr key={g.id}>
                  <td className="font-medium">{g.appName}</td><td>{g.entitlementName}</td><td><RiskTag risk={g.risk} /></td>
                  <td><SourceLabel source={g.source} /></td><td>{date(g.grantedAt)}</td>
                  <td>{g.expiresAt ? <span title={date(g.expiresAt)}>{ago(g.expiresAt)}</span> : <span className="text-ink-faint">No end date</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Section>
    </>
  );
}

/** Non-human identities this person owns: confirm they're still needed, or stop one. */
function MyWorkloads() {
  const list = useLoad(() => get<Workload[]>("/api/me/workloads"));
  const [error, setError] = useState<string | null>(null);
  if (!list.data || list.data.length === 0) return null;
  const due = (w: Workload) => Date.now() - new Date(w.attestedAt).getTime() > 75 * 86400000 || new Date(w.expiresAt).getTime() - Date.now() < 21 * 86400000;
  return (
    <Section title="Agents and services you own" className="mt-8" description="You're accountable for what these do. Confirm they're still needed, or stop one at once.">
      <ErrorNote message={error} />
      <ul className="divide-y divide-rule-soft">
        {list.data.map((w) => (
          <li key={w.id} className="flex flex-wrap items-center gap-3 px-4 py-3">
            <div className="min-w-0 flex-1">
              <p className="font-semibold">{w.name} <span className="ml-1 text-xs font-normal text-ink-faint">{KIND[w.kind]}, {w.scopes} scopes</span></p>
              <p className="text-[0.8125rem] text-ink-soft">{w.status === "SUSPENDED" ? `Suspended: ${w.statusReason}` : `Ends ${date(w.expiresAt)}. Last used ${w.lastUsedAt ? ago(w.lastUsedAt) : "never"}.`}</p>
            </div>
            {w.status === "ACTIVE" && (
              <>
                <button className={`btn btn-sm ${due(w) ? "btn-primary" : "btn-quiet"}`} onClick={async () => {
                  try { await post(`/api/me/workloads/${w.id}/attest`); list.reload(); } catch (e) { setError(e instanceof ApiError ? e.problem.detail : "That didn't work."); }
                }}>Still needed</button>
                <button className="btn btn-quiet btn-sm" onClick={async () => {
                  const reason = prompt(`Stop ${w.name} now? It gets no new tokens and its tokens are revoked. An administrator can start it again. Why?`);
                  if (!reason) return;
                  try { await post(`/api/me/workloads/${w.id}/suspend`, { reason }); list.reload(); } catch (e) { setError(e instanceof ApiError ? e.problem.detail : "That didn't work."); }
                }}>Stop it</button>
              </>
            )}
          </li>
        ))}
      </ul>
    </Section>
  );
}
