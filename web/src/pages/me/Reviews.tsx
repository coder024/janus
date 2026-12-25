import { useState } from "react";
import { ApiError, get, post, type ReviewItem } from "../../lib/api";
import { useLoad } from "../../lib/useLoad";
import { ago, date } from "../../lib/format";
import { Empty, ErrorNote, Loading, PageHeader, RiskTag, Section, SourceLabel, Tag } from "../../components/ui";

export function Reviews() {
  const { data, error, setData } = useLoad(() => get<ReviewItem[]>("/api/me/reviews"));
  const campaigns = new Map<string, ReviewItem[]>();
  data?.forEach((i) => campaigns.set(i.campaignName, [...(campaigns.get(i.campaignName) ?? []), i]));
  const replace = (item: ReviewItem) => setData((d) => d?.map((x) => (x.id === item.id ? item : x)) ?? null);
  return (
    <>
      <PageHeader title="Access reviews" intro="Confirm that each person still needs their access. Each item has a recommendation and the facts behind it; you decide. Removing access takes effect immediately." />
      <ErrorNote message={error} />
      {!data ? <Loading /> : data.length === 0 ? <div className="sheet"><Empty title="No reviews assigned to you" /></div> : (
        <div className="grid gap-6">
          {[...campaigns.entries()].map(([name, items]) => {
            const left = items.filter((i) => !i.decision).length;
            return (
              <Section key={name} title={name} aside={<span className="text-sm text-ink-soft">{left === 0 ? "All done" : `${left} of ${items.length} left`}</span>}>
                <ul className="divide-y divide-rule-soft">{items.map((i) => <ReviewRow key={i.id} item={i} onDecided={replace} />)}</ul>
              </Section>
            );
          })}
        </div>
      )}
    </>
  );
}

function ReviewRow({ item, onDecided }: { item: ReviewItem; onDecided: (i: ReviewItem) => void }) {
  const [comment, setComment] = useState("");
  const [needComment, setNeedComment] = useState<"KEEP" | "REVOKE" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function decide(decision: "KEEP" | "REVOKE") {
    if (decision !== item.recommendation && !comment) { setNeedComment(decision); return; }
    setBusy(true); setError(null);
    try { onDecided(await post<ReviewItem>(`/api/me/reviews/${item.id}`, { decision, comment: comment || null })); }
    catch (e) { setError(e instanceof ApiError ? e.problem.detail : "Couldn't save."); }
    finally { setBusy(false); }
  }

  return (
    <li className="grid gap-3 px-4 py-4 md:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)_auto] md:items-start">
      <div>
        <p className="font-semibold">{item.identityName}</p>
        <p className="text-sm text-ink-soft">{item.department ?? "-"}{item.identityStatus !== "ACTIVE" && <> · <span className="text-bad">{item.identityStatus.toLowerCase()}</span></>}</p>
        <p className="mt-1.5 text-sm"><span className="font-medium">{item.appName}</span>: {item.entitlementName} <RiskTag risk={item.risk} /></p>
        <p className="mt-1 text-xs text-ink-faint"><SourceLabel source={item.source} /> {date(item.grantedAt)} · last used {ago(item.lastUsedAt).toLowerCase()}</p>
      </div>
      <div className="text-sm">
        <Tag tone={item.recommendation === "KEEP" ? "ok" : "warn"}>Recommended: {item.recommendation === "KEEP" ? "keep" : "remove"}</Tag>
        <ul className="mt-1.5 list-disc pl-5 text-ink-soft">{item.reasons.map((r) => <li key={r}>{r}</li>)}</ul>
      </div>
      <div className="grid gap-2 md:w-56">
        {item.decision ? (
          <p className="text-sm"><Tag tone={item.decision === "KEEP" ? "ok" : "muted"}>{item.decision === "KEEP" ? "Kept" : "Removed"}</Tag>
            {item.comment && <span className="mt-1 block text-ink-soft">"{item.comment}"</span>}</p>
        ) : (
          <>
            <div className="flex gap-2">
              <button className="btn btn-quiet btn-sm flex-1" disabled={busy} onClick={() => decide("KEEP")}>Keep</button>
              <button className="btn btn-danger btn-sm flex-1" disabled={busy} onClick={() => decide("REVOKE")}>Remove</button>
            </div>
            {needComment && (
              <label className="field">Why {needComment === "KEEP" ? "keep it" : "remove it"} against the recommendation?
                <input autoFocus value={comment} onChange={(e) => setComment(e.target.value)}
                       onKeyDown={(e) => { if (e.key === "Enter" && comment) decide(needComment); }} />
              </label>
            )}
            <ErrorNote message={error} />
          </>
        )}
      </div>
    </li>
  );
}
