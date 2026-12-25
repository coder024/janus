import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { Search } from "lucide-react";
import { get } from "../../lib/api";
import { useLoad } from "../../lib/useLoad";
import { ago, plural } from "../../lib/format";
import { RESOLUTION, type Incident } from "../../lib/security";
import { Empty, ErrorNote, Loading, PageHeader } from "../../components/ui";
import { IncidentStatusTag, SeverityTag, Technique } from "../../components/security";

const TABS: [string, string][] = [["OPEN", "Open"], ["NEW", "New"], ["INVESTIGATING", "Investigating"], ["CONTAINED", "Contained"], ["RESOLVED", "Resolved"], ["", "All"]];
const SUBJECT: Record<string, string> = { IDENTITY: "Person", WORKLOAD: "Workload", IP: "IP address", ACCOUNT: "Account" };

export function Incidents() {
  const [params, setParams] = useSearchParams();
  const status = params.get("status") ?? "OPEN";
  const severity = params.get("severity") ?? "";
  const [q, setQ] = useState(params.get("q") ?? "");
  const query = new URLSearchParams({ status, severity, q: params.get("q") ?? "" }).toString();
  const { data, error } = useLoad(() => get<Incident[]>(`/api/admin/security/incidents?${query}`), [query]);
  const set = (k: string, v: string) => {
    const p = new URLSearchParams(params);
    p.set(k, v);
    setParams(p);
  };
  return (
    <>
      <PageHeader title="Incidents" crumbs={[{ to: "/admin/security", label: "Threat overview" }]}
                  intro="Alerts about the same person, workload or IP address are grouped into one incident. Acknowledge it, contain it, then resolve it with a verdict." />
      <div role="tablist" className="mb-4 flex flex-wrap gap-1 border-b border-rule">
        {TABS.map(([k, label]) => (
          <button key={k || "all"} role="tab" aria-selected={status === k} onClick={() => set("status", k)}
                  className={`-mb-px border-b-2 px-3 py-2 text-[0.8125rem] font-semibold ${status === k ? "border-verdigris text-ink" : "border-transparent text-ink-soft hover:text-ink"}`}>{label}</button>
        ))}
      </div>
      <form className="mb-4 flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); set("q", q); }}>
        <label className="field min-w-[16rem] flex-1">Search
          <span className="relative"><Search className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-ink-faint" aria-hidden />
            <input className="input pl-8" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Incident number, person, IP address or title" /></span>
        </label>
        <label className="field">Severity
          <select className="input" value={severity} onChange={(e) => set("severity", e.target.value)}>
            <option value="">Any</option><option value="CRITICAL">Critical</option><option value="HIGH">High</option><option value="MEDIUM">Medium</option><option value="LOW">Low</option>
          </select>
        </label>
      </form>
      {error ? <ErrorNote message={error} /> : !data ? <Loading /> : data.length === 0 ? (
        <div className="sheet"><Empty title={status === "OPEN" ? "No open incidents" : "No incidents match"}>
          {status === "OPEN" ? "Detections run every 30 seconds. New alerts open incidents here." : "Try another status or search."}</Empty></div>
      ) : (
        <div className="sheet overflow-x-auto">
          <table className="table">
            <thead><tr><th>Severity</th><th>Incident</th><th>About</th><th>Status</th><th>With</th><th>Techniques</th><th>Opened</th></tr></thead>
            <tbody>{data.map((i) => (
              <tr key={i.id}>
                <td><SeverityTag severity={i.severity} /></td>
                <td className="max-w-[48ch]"><Link to={`/admin/security/incidents/${i.id}`} className="font-semibold hover:underline">
                  <span className="mr-1 font-normal text-ink-faint">#{i.number}</span>{i.title}</Link>
                  <p className="text-xs text-ink-faint">{plural(i.alerts, "alert")}, last {ago(i.lastAlertAt)}</p></td>
                <td><span className="block text-xs text-ink-faint">{SUBJECT[i.subjectType]}</span>{i.subjectName}</td>
                <td><IncidentStatusTag status={i.status} />{i.resolution && <span className="block text-xs text-ink-faint">{RESOLUTION[i.resolution]}</span>}</td>
                <td>{i.assigneeName ?? <span className="text-ink-faint">Unassigned</span>}</td>
                <td><span className="flex flex-wrap gap-1">{i.techniques.map((t) => <Technique key={t} id={t} />)}</span></td>
                <td className="whitespace-nowrap">{ago(i.openedAt)}{i.overdue && <span className="block text-xs font-semibold text-bad">Acknowledge now</span>}</td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      )}
    </>
  );
}
