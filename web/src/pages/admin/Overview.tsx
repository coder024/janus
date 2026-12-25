import { Link } from "react-router";
import { AlertTriangle, ChevronRight, CircleAlert, Info } from "lucide-react";
import { get } from "../../lib/api";
import { useLoad } from "../../lib/useLoad";
import { plural } from "../../lib/format";
import { ErrorNote, Loading, PageHeader, Section, Stat, StatStrip } from "../../components/ui";
import { SignInChart } from "../../components/SignInChart";

type OverviewData = {
  identities: Record<string, number>;
  mfa: { enrolled: number; active: number; adminsWithout: number; passkeys: number };
  signIns24h: { success: number; failed: number; blocked: number; risky: number };
  signInsByDay: { day: string; success: number; mfaChallenges: number; failed: number; blocked: number }[];
  governance: { pendingRequests: number; activeCampaigns: number; openReviews: number; sodViolations: number; grants: number; expiringSoon: number; provisioningFailures: number };
  methods14d: Record<string, number>;
  workloads: { active: number; agents: number; suspended: number; tokens24h: number; denied24h: number };
  workloadFindings: Record<string, number>;
  incidents: { severe: number; open: number };
  topApps14d: { name: string; success: number; failed: number }[];
  dormant: number;
  withoutManager: number;
};

const METHOD: Record<string, string> = { SSO: "Existing session (single sign-on)", PASSWORD: "Password", PASSKEY: "Passkey", FEDERATED: "Microsoft or Google" };
const n = (v: number) => v.toLocaleString("en-IN");

export function Overview() {
  const { data, error } = useLoad(() => get<OverviewData>("/api/admin/overview"));
  if (error) return <ErrorNote message={error} />;
  if (!data) return <Loading />;
  const g = data.governance;
  const coverage = data.mfa.active ? Math.round((data.mfa.enrolled / data.mfa.active) * 100) : 0;
  type Level = "bad" | "warn" | "info";
  const attention: { n: number; text: string; to: string; level: Level }[] = [
    { n: data.mfa.adminsWithout, text: `${plural(data.mfa.adminsWithout, "administrator")} without MFA`, to: "/admin/identities?filter=mfa", level: "bad" as Level },
    { n: g.sodViolations, text: plural(g.sodViolations, "separation-of-duties conflict"), to: "/admin/governance?tab=sod", level: "bad" as Level },
    { n: g.provisioningFailures, text: plural(g.provisioningFailures, "provisioning failure"), to: "/admin/settings?tab=provisioning", level: "bad" as Level },
    { n: data.incidents.severe, text: `${plural(data.incidents.severe, "high or critical security incident")} open`, to: "/admin/security/incidents", level: "bad" as Level },
    { n: data.incidents.open - data.incidents.severe, text: `${plural(data.incidents.open - data.incidents.severe, "other security incident")} to triage`, to: "/admin/security/incidents", level: "warn" as Level },
    { n: data.workloadFindings.HIGH ?? 0, text: `${plural(data.workloadFindings.HIGH ?? 0, "high-risk finding")} on agents and service accounts`, to: "/admin/workloads?tab=findings", level: "bad" as Level },
    { n: data.workloads.denied24h, text: `${plural(data.workloads.denied24h, "workload token")} refused in 24 hours`, to: "/admin/workloads?tab=activity", level: "warn" as Level },
    { n: (data.workloadFindings.MEDIUM ?? 0) + (data.workloadFindings.LOW ?? 0), text: `${plural((data.workloadFindings.MEDIUM ?? 0) + (data.workloadFindings.LOW ?? 0), "least-privilege finding")} to tidy`, to: "/admin/workloads?tab=findings", level: "info" as Level },
    { n: data.dormant, text: `${plural(data.dormant, "dormant account")} still holding access`, to: "/admin/identities?filter=dormant", level: "warn" as Level },
    { n: data.withoutManager, text: `${plural(data.withoutManager, "person", "people")} without an active manager`, to: "/admin/identities?filter=no-manager", level: "warn" as Level },
    { n: g.pendingRequests, text: `${plural(g.pendingRequests, "access request")} waiting for approval`, to: "/admin/governance", level: "info" as Level },
    { n: g.openReviews, text: `${plural(g.openReviews, "review item")} not yet decided`, to: "/admin/governance?tab=campaigns", level: "info" as Level },
    { n: g.expiringSoon, text: `${plural(g.expiringSoon, "grant")} ending in the next 7 days`, to: "/admin/governance", level: "info" as Level },
  ].filter((a) => a.n > 0);
  const levelIcon = { bad: <CircleAlert className="size-4 text-bad" aria-label="Urgent" />, warn: <AlertTriangle className="size-4 text-warn" aria-label="Check" />, info: <Info className="size-4 text-info" aria-label="To do" /> };
  const methodTotal = Object.values(data.methods14d).reduce((a, b) => a + b, 0) || 1;
  const appMax = Math.max(1, ...data.topApps14d.map((a) => a.success));

  return (
    <>
      <PageHeader title="Overview" intro="Who can get in, how they're getting in, and what needs a decision."
                  actions={<Link to="/admin/logs" className="btn btn-quiet">Open sign-in log</Link>} />
      <StatStrip>
        <Stat label="Active people" value={n(data.identities.ACTIVE ?? 0)} to="/admin/identities"
              note={`${data.identities.STAGED ?? 0} starting soon, ${data.identities.SUSPENDED ?? 0} suspended`} />
        <Stat label="MFA coverage" value={`${coverage}%`} to="/admin/identities?filter=mfa" tone={coverage < 50 ? "warn" : undefined}
              note={`${data.mfa.enrolled} of ${data.mfa.active} people, ${data.mfa.passkeys} with a passkey`} />
        <Stat label="Sign-ins, last 24 hours" value={n(data.signIns24h.success)} to="/admin/logs"
              note={`${data.signIns24h.risky} at medium or high risk`} />
        <Stat label="Agents and service accounts" value={n(data.workloads.active)} to="/admin/workloads"
              note={`${data.workloads.agents} AI agents, ${n(data.workloads.tokens24h)} tokens in 24 hours`} />
        <Stat label="Failed or blocked, last 24 hours" value={n(data.signIns24h.failed + data.signIns24h.blocked)} to="/admin/logs"
              tone={data.signIns24h.blocked > 0 ? "bad" : undefined} note={`${data.signIns24h.blocked} stopped by a policy or assignment`} />
      </StatStrip>

      <div className="mt-5 grid gap-5 xl:grid-cols-[minmax(0,1.65fr)_minmax(0,1fr)]">
        <Section title="Sign-ins" description="Successful sign-ins per day, last 14 days (UTC)">
          <SignInChart days={data.signInsByDay} />
        </Section>
        <Section title="Needs attention" description={attention.length ? `${attention.length} ${attention.length === 1 ? "item" : "items"}` : undefined}>
          {attention.length === 0 ? <p className="px-4 py-8 text-center text-ink-soft">Nothing needs attention.</p> : (
            <ul className="divide-y divide-rule-soft">
              {attention.map((a) => (
                <li key={a.to + a.text}>
                  <Link to={a.to} className="flex items-center gap-3 px-4 py-2.5 hover:bg-[#fafbfb]">
                    {levelIcon[a.level]}
                    <span className={`flex-1 ${a.level === "bad" ? "font-semibold" : ""}`}>{a.text}</span>
                    <ChevronRight className="size-4 text-ink-faint" aria-hidden />
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Section>
      </div>

      <div className="mt-5 grid gap-5 lg:grid-cols-2">
        <Section title="How people sign in" description="Successful sign-ins in the last 14 days, by method">
          <ul className="grid gap-3 px-4 py-4">
            {Object.entries(data.methods14d).map(([m, v]) => (
              <li key={m}>
                <div className="flex justify-between text-[0.8125rem]"><span>{METHOD[m] ?? m}</span><span className="num text-ink-soft">{n(v)} ({Math.round((v / methodTotal) * 100)}%)</span></div>
                <div className="mt-1.5 h-2 rounded-full bg-rule-soft"><div className="h-2 rounded-full bg-verdigris" style={{ width: `${(v / methodTotal) * 100}%` }} /></div>
              </li>
            ))}
          </ul>
        </Section>
        <Section title="Busiest applications" description="Sign-ins in the last 14 days">
          <table className="table">
            <thead><tr><th>Application</th><th className="w-1/2">Signed in</th><th className="r">Failed or blocked</th></tr></thead>
            <tbody>{data.topApps14d.map((a) => (
              <tr key={a.name}>
                <td className="font-medium">{a.name}</td>
                <td><div className="flex items-center gap-2"><div className="h-1.5 rounded-full bg-verdigris" style={{ width: `${(a.success / appMax) * 70}%` }} /><span className="num text-ink-soft">{n(a.success)}</span></div></td>
                <td className={`r num ${a.failed ? "font-semibold text-bad" : "text-ink-faint"}`}>{n(a.failed)}</td>
              </tr>
            ))}</tbody>
          </table>
        </Section>
      </div>
      <p className="mt-5 text-xs text-ink-faint">{n(g.grants)} active grants. {plural(g.activeCampaigns, "access review")} running.</p>
    </>
  );
}
