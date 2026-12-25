import { useState } from "react";

type Day = { day: string; success: number; mfaChallenges: number; failed: number; blocked: number };

/**
 * Successful sign-ins per day as columns, with failed and blocked attempts as a separate row of counts
 * beneath (a different measure, so it gets its own scale rather than sharing an axis). Hover or focus a
 * day for the full breakdown.
 */
export function SignInChart({ days }: { days: Day[] }) {
  const [hover, setHover] = useState<number | null>(null);
  const max = Math.max(1, ...days.map((d) => d.success));
  const nice = Math.ceil(max / 10) * 10 || 10;
  const H = 150;
  const fmt = new Intl.DateTimeFormat("en-IN", { day: "numeric", month: "short" });
  const label = (d: Day) => fmt.format(new Date(d.day + "T00:00:00"));
  const h = hover == null ? null : days[hover];

  return (
    <figure className="px-4 pb-4 pt-3">
      <div className="mb-2 flex min-h-10 items-start justify-between gap-4 text-sm" aria-live="polite">
        {h ? (
          <p><span className="font-semibold">{label(h)}</span>: {h.success} signed in · {h.mfaChallenges} asked for MFA ·{" "}
            <span className={h.failed ? "text-bad" : ""}>{h.failed} failed</span> · <span className={h.blocked ? "text-bad" : ""}>{h.blocked} blocked</span></p>
        ) : <p className="text-ink-faint">Hover or focus a day for the breakdown</p>}
      </div>
      <div className="relative grid grid-cols-[2.25rem_1fr] gap-2">
        <div className="relative text-right text-xs text-ink-faint" style={{ height: H }} aria-hidden>
          <span className="absolute right-0 top-0 -translate-y-1/2">{nice}</span>
          <span className="absolute right-0 top-1/2 -translate-y-1/2">{nice / 2}</span>
          <span className="absolute bottom-0 right-0 translate-y-1/2">0</span>
        </div>
        <div>
          <div className="relative flex items-end gap-[2px] border-b border-ink-faint" style={{ height: H }}>
            <div className="pointer-events-none absolute inset-x-0 top-0 border-t border-dashed border-rule" aria-hidden />
            <div className="pointer-events-none absolute inset-x-0 top-1/2 border-t border-dashed border-rule" aria-hidden />
            {days.map((d, i) => (
              <button key={d.day} type="button" className="group relative flex h-full flex-1 items-end justify-center focus:outline-none"
                      onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)} onFocus={() => setHover(i)} onBlur={() => setHover(null)}
                      aria-label={`${label(d)}: ${d.success} successful sign-ins, ${d.failed} failed, ${d.blocked} blocked`}>
                <span className={`w-full max-w-6 rounded-t-[4px] ${hover === i ? "bg-verdigris-deep" : "bg-verdigris"} group-focus-visible:outline group-focus-visible:outline-2 group-focus-visible:outline-verdigris`}
                      style={{ height: `${(d.success / nice) * 100}%`, minHeight: d.success ? 2 : 0 }} />
              </button>
            ))}
          </div>
          <div className="mt-1 flex gap-[2px] text-[11px] text-ink-faint" aria-hidden>
            {days.map((d, i) => <span key={d.day} className="flex-1 text-center">{i % 2 === 0 || i === days.length - 1 ? fmt.format(new Date(d.day + "T00:00:00")).split(" ")[0] : ""}</span>)}
          </div>
          <div className="mt-3 flex gap-[2px] border-t border-rule-soft pt-2 text-center text-xs" aria-hidden>
            {days.map((d, i) => {
              const bad = d.failed + d.blocked;
              return <span key={d.day} className={`flex-1 num ${bad ? "font-semibold text-bad" : "text-ink-faint"} ${hover === i ? "underline" : ""}`}>{bad || "·"}</span>;
            })}
          </div>
        </div>
      </div>
      <figcaption className="mt-2 grid grid-cols-[2.25rem_1fr] gap-2 text-xs text-ink-faint">
        <span />
        <span className="flex flex-wrap gap-x-4 gap-y-1">
          <span className="inline-flex items-center gap-1.5"><span className="size-2.5 rounded-sm bg-verdigris" aria-hidden /> Signed in</span>
          <span className="inline-flex items-center gap-1.5"><span className="font-semibold text-bad">3</span> Failed or blocked that day</span>
        </span>
      </figcaption>
    </figure>
  );
}
