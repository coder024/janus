import { Fragment, useState } from "react";
import { useSearchParams } from "react-router";
import { ChevronDown, ChevronRight, Search } from "lucide-react";
import { get, type Page, type SignIn } from "../../lib/api";
import { useLoad } from "../../lib/useLoad";
import { dateTime } from "../../lib/format";
import { Empty, ErrorNote, Loading, PageHeader, Pager, RiskTag, SignInResult, Tag } from "../../components/ui";

type AuditEvent = { id: number; actor: string; action: string; targetType: string | null; targetId: string | null; targetName: string | null; details: Record<string, unknown>; at: string };

const METHOD: Record<string, string> = { PASSWORD: "Password", PASSKEY: "Passkey", FEDERATED: "Federated", SSO: "Existing session" };

export function Logs() {
  const [params, setParams] = useSearchParams();
  const tab = params.get("tab") ?? "sign-ins";
  return (
    <>
      <PageHeader title="Sign-ins and audit" intro="Every sign-in attempt with the policies that decided it, and every change anyone made: who, what and when. The audit trail can't be edited, even in the database." />
      <div role="tablist" className="mb-5 flex gap-1 border-b border-rule">
        {[["sign-ins", "Sign-ins"], ["audit", "Audit trail"]].map(([k, label]) => (
          <button key={k} role="tab" aria-selected={tab === k} onClick={() => setParams({ tab: k })}
                  className={`-mb-px border-b-2 px-3 py-2 text-sm font-semibold ${tab === k ? "border-verdigris" : "border-transparent text-ink-soft hover:text-ink"}`}>{label}</button>
        ))}
      </div>
      {tab === "sign-ins" ? <SignIns /> : <AuditTrail />}
    </>
  );
}

function SearchBox({ value, onChange, placeholder }: { value: string; onChange: (v: string) => void; placeholder: string }) {
  return (
    <label className="relative min-w-64 flex-1"><span className="sr-only">{placeholder}</span>
      <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-ink-faint" aria-hidden />
      <input className="h-[2.375rem] w-full rounded-md border border-rule bg-sheet pl-9 pr-3" placeholder={placeholder} value={value} onChange={(e) => onChange(e.target.value)} />
    </label>
  );
}

function SignIns() {
  const [q, setQ] = useState("");
  const [result, setResult] = useState("");
  const [page, setPage] = useState(0);
  const [open, setOpen] = useState<number | null>(null);
  const { data, error } = useLoad(() => get<Page<SignIn>>(`/api/admin/sign-ins?q=${encodeURIComponent(q)}&result=${result}&page=${page}&size=30`), [q, result, page]);
  return (
    <>
      <div className="mb-4 flex flex-wrap gap-3">
        <SearchBox value={q} onChange={(v) => { setQ(v); setPage(0); }} placeholder="Search by email, IP address or application" />
        <select aria-label="Result" className="h-[2.375rem] rounded-md border border-rule bg-sheet px-3" value={result} onChange={(e) => { setResult(e.target.value); setPage(0); }}>
          <option value="">Any result</option><option value="SUCCESS">Signed in</option><option value="FAILURE">Wrong password</option><option value="MFA_REQUIRED">MFA asked</option>
          <option value="MFA_FAILED">Wrong code</option><option value="BLOCKED">Blocked</option><option value="NOT_ASSIGNED">Not assigned</option>
        </select>
      </div>
      <ErrorNote message={error} />
      <section className="sheet overflow-hidden">
        {!data ? <Loading /> : data.items.length === 0 ? <Empty title="No sign-ins match" /> : (
          <div className="overflow-x-auto"><table className="table">
            <thead><tr><th /><th>When</th><th>Who</th><th>Application</th><th>Method</th><th>Result</th><th>Risk</th><th>IP address</th></tr></thead>
            <tbody>{data.items.map((s) => (
              <Fragment key={s.id}>
                <tr className="link" onClick={() => setOpen(open === s.id ? null : s.id)}>
                  <td className="w-6 text-ink-faint">{s.policies.length > 0 && (open === s.id ? <ChevronDown className="size-4" aria-label="Hide policies" /> : <ChevronRight className="size-4" aria-label="Show policies" />)}</td>
                  <td className="whitespace-nowrap">{dateTime(s.at)}</td>
                  <td>{s.displayName ?? s.username}<span className="block text-xs text-ink-faint">{s.username}</span></td>
                  <td>{s.appName ?? (s.clientId ?? "Janus")}</td>
                  <td className="whitespace-nowrap">{METHOD[s.method ?? ""] ?? "Password"}</td>
                  <td><SignInResult result={s.result} /><span className="block max-w-xs text-xs text-ink-faint">{s.reason}</span></td>
                  <td><RiskTag risk={s.risk} /></td><td className="mono">{s.ip}</td>
                </tr>
                {open === s.id && s.policies.length > 0 && (
                  <tr><td /><td colSpan={7} className="bg-[#f7f9fa]">
                    <p className="mb-1 text-xs font-semibold text-ink-soft">Conditional Access</p>
                    <ul className="grid gap-1 text-sm">{s.policies.map((p) => (
                      <li key={p.id} className="flex flex-wrap items-center gap-2">
                        {p.enforced ? <Tag tone={p.control === "BLOCK" ? "bad" : "info"}>{p.control === "BLOCK" ? "Blocked" : "Required MFA"}</Tag>
                          : p.matched ? <Tag tone="warn">Report only: would {p.control === "BLOCK" ? "block" : "require MFA"}</Tag> : <Tag tone="muted">Not applied</Tag>}
                        <span>{p.name}</span>{!p.matched && <span className="text-ink-faint">{p.why.toLowerCase()}</span>}
                      </li>))}</ul>
                    {s.userAgent && <p className="mt-2 text-xs text-ink-faint">{s.userAgent}</p>}
                  </td></tr>
                )}
              </Fragment>
            ))}</tbody>
          </table></div>
        )}
        {data && <Pager page={data.page} size={data.size} total={data.totalItems} onPage={setPage} />}
      </section>
    </>
  );
}

function AuditTrail() {
  const [q, setQ] = useState("");
  const [page, setPage] = useState(0);
  const { data, error } = useLoad(() => get<Page<AuditEvent>>(`/api/admin/audit?q=${encodeURIComponent(q)}&page=${page}&size=40`), [q, page]);
  return (
    <>
      <div className="mb-4 flex"><SearchBox value={q} onChange={(v) => { setQ(v); setPage(0); }} placeholder="Search by person, action or target" /></div>
      <ErrorNote message={error} />
      <section className="sheet overflow-hidden">
        {!data ? <Loading /> : data.items.length === 0 ? <Empty title="Nothing matches" /> : (
          <div className="overflow-x-auto"><table className="table">
            <thead><tr><th>When</th><th>Who</th><th>Action</th><th>Target</th><th>Details</th></tr></thead>
            <tbody>{data.items.map((e) => (
              <tr key={e.id}><td className="whitespace-nowrap">{dateTime(e.at)}</td><td>{e.actor}</td><td><code className="mono">{e.action}</code></td>
                <td>{e.targetName ?? <span className="text-ink-faint">{e.targetType}</span>}</td>
                <td className="max-w-md text-xs text-ink-soft">{Object.entries(e.details).filter(([, v]) => v !== "" && v !== null).map(([k, v]) => (
                  <span key={k} className="mr-3 inline-block"><span className="text-ink-faint">{k}:</span> {typeof v === "object" ? JSON.stringify(v) : String(v)}</span>))}</td></tr>
            ))}</tbody>
          </table></div>
        )}
        {data && <Pager page={data.page} size={data.size} total={data.totalItems} onPage={setPage} />}
      </section>
    </>
  );
}
