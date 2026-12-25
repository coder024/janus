import { Link } from "react-router";
import { CheckCircle2, CircleAlert, Download, Printer } from "lucide-react";
import { get } from "../../lib/api";
import { useLoad } from "../../lib/useLoad";
import { dateTime } from "../../lib/format";
import { ErrorNote, Loading, PageHeader, Section } from "../../components/ui";

type Control = { framework: string; id: string; title: string; ok: boolean; evidence: string; link: string };
type Report = { generatedAt: string; passing: number; total: number; controls: Control[] };

const FRAMEWORK: Record<string, string> = {
  "SOC 2": "SOC 2 (Trust Services Criteria)",
  "ISO 27001": "ISO/IEC 27001:2022 Annex A",
  "AI governance": "AI agents (NIST AI RMF, ISO/IEC 42001, EU AI Act human oversight)",
};

export function Compliance() {
  const { data, error } = useLoad(() => get<Report>("/api/admin/compliance"));
  if (error) return <ErrorNote message={error} />;
  if (!data) return <Loading />;
  const groups = [...new Set(data.controls.map((c) => c.framework))];
  return (
    <>
      <PageHeader title="Compliance"
                  intro="Live checks an auditor would ask about, computed from Janus's own data each time you open this page. Evidence for your audit, not a certification."
                  actions={<>
                    <a className="btn btn-quiet" href="/api/admin/workloads/export.csv"><Download className="size-4" aria-hidden /> Non-human identities (CSV)</a>
                    <button className="btn btn-quiet" onClick={() => window.print()}><Printer className="size-4" aria-hidden /> Print</button>
                  </>} />
      <div className="sheet mb-5 flex flex-wrap items-center gap-x-6 gap-y-2 px-5 py-4">
        <p className="text-[1.75rem] font-semibold tracking-[-0.02em]">{data.passing} of {data.total}</p>
        <p className="text-ink-soft">controls pass now. {data.total - data.passing > 0 ? `${data.total - data.passing} need attention.` : "Nothing needs attention."}</p>
        <p className="ml-auto text-xs text-ink-faint">Checked {dateTime(data.generatedAt)}</p>
      </div>
      <div className="grid gap-5">
        {groups.map((g) => (
          <Section key={g} title={FRAMEWORK[g] ?? g}>
            <ul className="divide-y divide-rule-soft">
              {data.controls.filter((c) => c.framework === g).map((c, i) => (
                <li key={i} className="grid gap-1 px-4 py-3 sm:grid-cols-[1.5rem_6rem_1fr_auto] sm:items-start sm:gap-3">
                  {c.ok ? <CheckCircle2 className="mt-0.5 size-4 text-ok" aria-label="Passes" /> : <CircleAlert className="mt-0.5 size-4 text-bad" aria-label="Needs attention" />}
                  <code className="mono text-xs text-ink-faint sm:mt-0.5">{c.id}</code>
                  <div><p className="font-medium">{c.title}</p><p className="text-[0.8125rem] text-ink-soft">{c.evidence}</p></div>
                  <Link to={c.link} className="textlink text-[0.8125rem]">{c.ok ? "View" : "Fix"}</Link>
                </li>
              ))}
            </ul>
          </Section>
        ))}
      </div>
    </>
  );
}
