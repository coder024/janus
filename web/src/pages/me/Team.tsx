import { get, type Grant, type Identity } from "../../lib/api";
import { useLoad } from "../../lib/useLoad";
import { ago } from "../../lib/format";
import { Empty, ErrorNote, IdentityStatus, Loading, PageHeader, RiskTag, Section } from "../../components/ui";

export function Team() {
  const { data, error } = useLoad(() => get<{ identity: Identity; access: Grant[] }[]>("/api/me/team"));
  return (
    <>
      <PageHeader title="My team" intro="Your direct reports and what they can access. You can request access on their behalf from Request access." />
      <ErrorNote message={error} />
      {!data ? <Loading /> : data.length === 0 ? <div className="sheet"><Empty title="No direct reports" /></div> : (
        <div className="grid gap-4">
          {data.map(({ identity: p, access }) => (
            <Section key={p.id} title={p.displayName} aside={<IdentityStatus status={p.status} />}>
              <p className="px-4 pt-3 text-sm text-ink-soft">{p.title} · last signed in {ago(p.lastLoginAt).toLowerCase()}</p>
              <ul className="flex flex-wrap gap-2 px-4 py-3">
                {access.map((g) => (
                  <li key={g.id} className="inline-flex items-center gap-1.5 rounded-full border border-rule px-2.5 py-1 text-sm">
                    {g.appName}: {g.entitlementName} {g.risk !== "LOW" && <RiskTag risk={g.risk} />}
                  </li>
                ))}
              </ul>
            </Section>
          ))}
        </div>
      )}
    </>
  );
}
