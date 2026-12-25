import { useParams } from "react-router";
import { get, post, type Campaign, type ReviewItem } from "../../lib/api";
import { useLoad } from "../../lib/useLoad";
import { ago, date } from "../../lib/format";
import { useSession } from "../../lib/session";
import { ErrorNote, Loading, PageHeader, RiskTag, Section, Tag } from "../../components/ui";

export function CampaignDetail() {
  const { id } = useParams();
  const { me } = useSession();
  const { data, error, reload } = useLoad(() => get<{ campaign: Campaign; items: ReviewItem[] }>(`/api/admin/campaigns/${id}`), [id]);
  if (error) return <ErrorNote message={error} />;
  if (!data) return <Loading />;
  const c = data.campaign;
  const reviewers = new Map<string, { total: number; done: number }>();
  data.items.forEach((i) => { const r = reviewers.get(i.reviewerName) ?? { total: 0, done: 0 }; r.total++; if (i.decision) r.done++; reviewers.set(i.reviewerName, r); });
  async function close() {
    if (!window.confirm(c.revokeOnClose ? "Close the review? Access nobody decided on will be removed." : "Close the review?")) return;
    await post(`/api/admin/campaigns/${c.id}/close`); reload();
  }
  return (
    <>
      <PageHeader crumbs={[{ to: "/admin/governance", label: "Governance" }, { to: "/admin/governance?tab=campaigns", label: "Access reviews" }]}
                  title={c.name} meta={c.status === "ACTIVE" ? <Tag tone="info">Due {date(c.dueAt)}</Tag> : <Tag tone="muted">Closed {date(c.completedAt)}</Tag>}
                  intro={`${c.appName ?? "All applications"}. ${c.decided} of ${c.items} decided, ${c.revoked} removed.`}
                  actions={me?.consoleRole === "ADMIN" && c.status === "ACTIVE" && <button className="btn btn-quiet" onClick={close}>Close review</button>} />
      <div className="grid gap-6 xl:grid-cols-[16rem_minmax(0,1fr)]">
        <Section title="Reviewers">
          <ul className="px-4 py-3 text-sm">{[...reviewers.entries()].map(([n, r]) => <li key={n} className="flex justify-between py-1"><span>{n}</span><span className={r.done < r.total ? "text-warn" : "text-ok"}>{r.done}/{r.total}</span></li>)}</ul>
        </Section>
        <Section title="Items">
          <div className="overflow-x-auto"><table className="table">
            <thead><tr><th>Person</th><th>Access</th><th>Recommendation</th><th>Decision</th><th>Reviewer</th></tr></thead>
            <tbody>{data.items.map((i) => (
              <tr key={i.id}>
                <td className="font-medium">{i.identityName}<span className="block text-xs font-normal text-ink-faint">{i.department}</span></td>
                <td>{i.appName}: {i.entitlementName} <RiskTag risk={i.risk} /><span className="block text-xs text-ink-faint">last used {ago(i.lastUsedAt).toLowerCase()}</span></td>
                <td>{i.recommendation === "KEEP" ? <Tag tone="ok">Keep</Tag> : <Tag tone="warn">Remove</Tag>}<span className="block text-xs text-ink-soft">{i.reasons.join("; ")}</span></td>
                <td>{i.decision ? (i.decision === "KEEP" ? <Tag tone="ok">Kept</Tag> : <Tag tone="muted">Removed</Tag>) : <span className="text-ink-faint">Waiting</span>}{i.comment && <span className="block text-xs text-ink-soft">"{i.comment}"</span>}</td>
                <td>{i.reviewerName}</td>
              </tr>))}</tbody>
          </table></div>
        </Section>
      </div>
    </>
  );
}
