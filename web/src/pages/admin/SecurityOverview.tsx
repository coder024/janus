import { Link } from "react-router";
import { ChevronRight, ShieldCheck } from "lucide-react";
import { get } from "../../lib/api";
import { useLoad } from "../../lib/useLoad";
import { ago, plural } from "../../lib/format";
import { health, type Alert, type Destination, type Incident, type Receiver, type Source } from "../../lib/security";
import { Empty, ErrorNote, Loading, PageHeader, Section, Stat, StatStrip, Tag } from "../../components/ui";
import { AlertsChart, IncidentStatusTag, SeverityTag, Technique } from "../../components/security";

type Overview = {
  stats: {
    openBySeverity: Record<string, number>; open: number; overdue: number; unassigned: number; mttaMinutes: number | null; mttrHours: number | null;
    resolved30d: number; truePositives30d: number; falsePositives30d: number; alertsByHour: [number, number, number][];
    topRules: { key: string; name: string; technique: string; alerts: number }[]; tactics: { tactic: string; alerts: number }[]; alerts24h: number; blockedIps: number;
  };
  open: Incident[];
  riskyIdentities: { id: string; displayName: string; username: string; status: string; level: string; incidents: number; topIncident: string; topIncidentNumber: number; topIncidentId: string }[];
  recentAlerts: Alert[];
  destinations: Destination[];
  receivers: Receiver[];
  sources: Source[];
};

function duration(min: number | null): string {
  if (min == null) return "-";
  if (min < 60) return `${Math.round(min)} min`;
  if (min < 60 * 48) return `${(min / 60).toFixed(1)} h`;
  return `${Math.round(min / 1440)} days`;
}

export function SecurityOverview() {
  const { data, error } = useLoad(() => get<Overview>("/api/admin/security/overview"));
  if (error) return <ErrorNote message={error} />;
  if (!data) return <Loading />;
  const s = data.stats;
  const sev = s.openBySeverity;
  const maxTactic = Math.max(1, ...s.tactics.map((t) => t.alerts));
  const integrations = [
    ...data.destinations.map((d) => ({ name: d.name, kind: d.kind === "SPLUNK_HEC" ? "Splunk" : "Webhook", h: health(d), note: d.backlog ? `${plural(d.backlog, "event")} waiting` : `${d.delivered.toLocaleString("en-IN")} sent` })),
    ...data.receivers.map((r) => ({ name: r.name, kind: "Shared Signals", h: health(r), note: r.pending ? `${plural(r.pending, "signal")} waiting` : `${plural(r.delivered, "signal")} sent` })),
  ];
  return (
    <>
      <PageHeader title="Threat overview"
                  intro="Identity threat detection and response: what Janus has spotted across sign-ins, access changes, AI agents and Rampart, and what's being done about it." />
      <StatStrip>
        <Stat label="Open incidents" value={s.open} to="/admin/security/incidents" tone={(sev.CRITICAL ?? 0) + (sev.HIGH ?? 0) ? "bad" : s.open ? "warn" : undefined}
              note={`${sev.CRITICAL ?? 0} critical, ${sev.HIGH ?? 0} high, ${sev.MEDIUM ?? 0} medium, ${sev.LOW ?? 0} low`} />
        <Stat label="Past acknowledgement target" value={s.overdue} tone={s.overdue ? "bad" : undefined} to="/admin/security/incidents"
              note={`${s.unassigned} unassigned. Targets: critical 15 min, high 1 h`} />
        <Stat label="Mean time to acknowledge" value={duration(s.mttaMinutes)} note="Last 30 days" />
        <Stat label="Mean time to resolve" value={s.mttrHours == null ? "-" : duration(s.mttrHours * 60)}
              note={`${s.resolved30d} resolved: ${s.truePositives30d} real, ${s.falsePositives30d} false positives`} />
        <Stat label="Alerts, 24 hours" value={s.alerts24h} note={`${plural(s.blockedIps, "IP address", "IP addresses")} blocked now`} />
      </StatStrip>

      <div className="mt-5 grid gap-5 xl:grid-cols-[minmax(0,1.35fr)_minmax(0,1fr)]">
        <Section title="Open incidents" aside={<Link to="/admin/security/incidents" className="textlink text-[0.8125rem]">All incidents</Link>}>
          {data.open.length === 0 ? <Empty title="No open incidents">New alerts open an incident here.</Empty> : (
            <ul className="divide-y divide-rule-soft">{data.open.map((i) => (
              <li key={i.id}><Link to={`/admin/security/incidents/${i.id}`} className="flex items-start gap-3 px-4 py-3 hover:bg-[#fafbfb]">
                <div className="w-[4.75rem] shrink-0 pt-0.5"><SeverityTag severity={i.severity} /></div>
                <div className="min-w-0 flex-1">
                  <p className="font-semibold"><span className="mr-1.5 font-normal text-ink-faint">#{i.number}</span>{i.title}</p>
                  <p className="text-[0.8125rem] text-ink-soft">{plural(i.alerts, "alert")}, last {ago(i.lastAlertAt)}{i.assigneeName ? `, with ${i.assigneeName}` : ", unassigned"}
                    {i.overdue && <span className="ml-1.5 font-semibold text-bad">Acknowledgement overdue</span>}</p>
                </div>
                <IncidentStatusTag status={i.status} />
                <ChevronRight className="mt-0.5 size-4 shrink-0 text-ink-faint" aria-hidden />
              </Link></li>
            ))}</ul>
          )}
        </Section>
        <Section title="Alerts" description="Last 24 hours, by hour">
          <AlertsChart hours={s.alertsByHour} />
        </Section>
      </div>

      <div className="mt-5 grid gap-5 xl:grid-cols-3">
        <Section title="People at risk" description="Open incidents raise their sign-in risk, so Conditional Access steps them up or blocks them">
          {data.riskyIdentities.length === 0 ? <Empty title="Nobody at elevated risk" /> : (
            <ul className="divide-y divide-rule-soft">{data.riskyIdentities.slice(0, 6).map((p) => (
              <li key={p.id}><Link to={`/admin/security/incidents/${p.topIncidentId}`} className="flex items-start gap-3 px-4 py-3 hover:bg-[#fafbfb]">
                <div className="min-w-0 flex-1"><p className="font-semibold">{p.displayName}</p>
                  <p className="truncate text-[0.8125rem] text-ink-soft">#{p.topIncidentNumber} {p.topIncident}</p></div>
                <Tag tone={p.level === "HIGH" ? "bad" : "warn"}>{p.level === "HIGH" ? "High risk" : "Medium risk"}</Tag>
              </Link></li>
            ))}</ul>
          )}
        </Section>
        <Section title="MITRE ATT&CK tactics" description="Alerts by attacker goal, last 30 days">
          {s.tactics.length === 0 ? <Empty title="No alerts in 30 days" /> : (
            <ul className="grid gap-2.5 px-4 py-4">{s.tactics.map((t) => (
              <li key={t.tactic} className="grid grid-cols-[8.5rem_1fr_2rem] items-center gap-3 text-[0.8125rem]">
                <span className="truncate">{t.tactic}</span>
                <span className="h-2.5 rounded-r-[4px] bg-verdigris" style={{ width: `${Math.max(3, (t.alerts / maxTactic) * 100)}%` }} aria-hidden />
                <span className="num text-right font-semibold">{t.alerts}</span>
              </li>
            ))}</ul>
          )}
          {s.topRules.length > 0 && (
            <div className="border-t border-rule-soft px-4 py-3">
              <p className="mb-2 text-xs font-semibold text-ink-faint">Busiest detections, 7 days</p>
              <ul className="grid gap-1.5">{s.topRules.slice(0, 4).map((r) => (
                <li key={r.key} className="flex items-center gap-2 text-[0.8125rem]">{r.technique && <Technique id={r.technique} />}<span className="flex-1 truncate">{r.name}</span><span className="num font-semibold">{r.alerts}</span></li>
              ))}</ul>
            </div>
          )}
        </Section>
        <Section title="Integrations" aside={<Link to="/admin/security/integrations" className="textlink text-[0.8125rem]">Manage</Link>}
                 description="Where Janus sends security events, and who sends events to Janus">
          {integrations.length === 0 && data.sources.length === 0 ? (
            <Empty title="Not connected yet" action={<Link to="/admin/security/integrations" className="btn btn-quiet">Connect Splunk or Rampart</Link>}>
              Stream events to your SIEM and push sign-out signals to connected apps.
            </Empty>
          ) : (
            <ul className="divide-y divide-rule-soft">
              {integrations.map((x) => (
                <li key={x.kind + x.name} className="flex items-center gap-3 px-4 py-2.5">
                  <div className="min-w-0 flex-1"><p className="truncate font-medium">{x.name}</p><p className="text-xs text-ink-faint">{x.kind}: {x.note}</p></div>
                  {x.h === "ok" ? <Tag tone="ok">Working</Tag> : x.h === "failing" ? <Tag tone="bad">Failing</Tag> : x.h === "off" ? <Tag tone="muted">Off</Tag> : <Tag tone="info">Waiting</Tag>}
                </li>
              ))}
              {data.sources.map((src) => (
                <li key={src.source} className="flex items-center gap-3 px-4 py-2.5">
                  <div className="min-w-0 flex-1"><p className="font-medium capitalize">{src.source}</p>
                    <p className="text-xs text-ink-faint">Sends events: {src.events.toLocaleString("en-IN")}, last {ago(src.lastReceivedAt)}</p></div>
                  <Tag tone="ok" icon={ShieldCheck}>Receiving</Tag>
                </li>
              ))}
            </ul>
          )}
        </Section>
      </div>

      <Section title="Latest alerts" className="mt-5" aside={<Link to="/admin/security/incidents?status=" className="textlink text-[0.8125rem]">Every incident</Link>}>
        {data.recentAlerts.length === 0 ? <Empty title="No alerts in the last 24 hours" /> : (
          <table className="table">
            <thead><tr><th>Severity</th><th>What happened</th><th>Technique</th><th>Incident</th><th>When</th></tr></thead>
            <tbody>{data.recentAlerts.map((a) => (
              <tr key={a.id}>
                <td><SeverityTag severity={a.severity} /></td>
                <td className="max-w-[60ch]"><p className="font-medium">{a.ruleName}</p><p className="text-[0.8125rem] text-ink-soft">{a.summary}</p></td>
                <td>{a.mitreTechnique ? <Technique id={a.mitreTechnique} name={a.mitreName} /> : <span className="text-ink-faint">-</span>}</td>
                <td><Link to={`/admin/security/incidents/${a.incidentId}`} className="textlink">#{a.incidentNumber}</Link></td>
                <td className="whitespace-nowrap text-ink-soft">{ago(a.at)}</td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </Section>
    </>
  );
}
