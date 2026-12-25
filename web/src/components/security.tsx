import { useState } from "react";
import { CircleDot, Search, ShieldCheck, Siren, CheckCircle2 } from "lucide-react";
import { Tag } from "./ui";
import type { IncidentStatus, Severity } from "../lib/security";
import { dateTime } from "../lib/format";

export function SeverityTag({ severity }: { severity: Severity }) {
  if (severity === "CRITICAL") return <Tag tone="bad" icon={Siren}>Critical</Tag>;
  if (severity === "HIGH") return <Tag tone="bad">High</Tag>;
  if (severity === "MEDIUM") return <Tag tone="warn">Medium</Tag>;
  return <Tag tone="muted" icon={CircleDot}>Low</Tag>;
}

export function IncidentStatusTag({ status }: { status: IncidentStatus }) {
  if (status === "NEW") return <Tag tone="info" icon={CircleDot}>New</Tag>;
  if (status === "INVESTIGATING") return <Tag tone="info" icon={Search}>Investigating</Tag>;
  if (status === "CONTAINED") return <Tag tone="ok" icon={ShieldCheck}>Contained</Tag>;
  return <Tag tone="muted" icon={CheckCircle2}>Resolved</Tag>;
}

export function Technique({ id, name }: { id: string; name?: string | null }) {
  const url = `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
  return (
    <a href={url} target="_blank" rel="noreferrer" title={name ?? undefined}
       className="mono inline-flex items-center rounded border border-rule bg-sheet px-1.5 py-[0.05rem] text-[0.7rem] text-ink-soft hover:border-ink-faint hover:text-ink">
      {id}
    </a>
  );
}

type Hour = [number, number, number]; // epoch seconds, all alerts, high and critical

/**
 * Alerts per hour for the last day: one column per hour, high and critical at the base in red, the rest above
 * in slate. Hover or focus an hour for its counts.
 */
export function AlertsChart({ hours }: { hours: Hour[] }) {
  const [hover, setHover] = useState<number | null>(null);
  const max = Math.max(1, ...hours.map((h) => h[1]));
  const top = max <= 4 ? 4 : Math.ceil(max / 4) * 4;
  const H = 120;
  const fmt = new Intl.DateTimeFormat("en-IN", { hour: "numeric" });
  const h = hover == null ? null : hours[hover];
  return (
    <figure className="px-4 pb-4 pt-3">
      <div className="mb-2 min-h-5 text-sm" aria-live="polite">
        {h ? <p><span className="font-semibold">{fmt.format(new Date(h[0] * 1000))}</span>: {h[1]} alerts, {h[2]} high or critical</p>
           : <p className="text-ink-faint">Hover or focus an hour for its counts</p>}
      </div>
      <div className="grid grid-cols-[1.75rem_1fr] gap-2">
        <div className="relative text-right text-xs text-ink-faint" style={{ height: H }} aria-hidden>
          <span className="absolute right-0 top-0 -translate-y-1/2">{top}</span>
          <span className="absolute right-0 top-1/2 -translate-y-1/2">{top / 2}</span>
          <span className="absolute bottom-0 right-0 translate-y-1/2">0</span>
        </div>
        <div>
          <div className="relative flex items-end gap-[3px] border-b border-ink-faint" style={{ height: H }}>
            <div className="pointer-events-none absolute inset-x-0 top-0 border-t border-dashed border-rule" aria-hidden />
            <div className="pointer-events-none absolute inset-x-0 top-1/2 border-t border-dashed border-rule" aria-hidden />
            {hours.map((x, i) => {
              const severe = (x[2] / top) * H, rest = ((x[1] - x[2]) / top) * H;
              return (
                <button key={x[0]} type="button" className="relative flex h-full flex-1 flex-col items-stretch justify-end focus:outline-none"
                        onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)} onFocus={() => setHover(i)} onBlur={() => setHover(null)}
                        aria-label={`${fmt.format(new Date(x[0] * 1000))}: ${x[1]} alerts, ${x[2]} high or critical`}>
                  {hover === i && <span className="absolute inset-0 rounded-sm bg-rule-soft" aria-hidden />}
                  {rest > 0 && <span className={`relative w-full bg-[#7b8794] ${x[2] ? "mb-[2px]" : ""} rounded-t-[4px]`} style={{ height: rest }} />}
                  {severe > 0 && <span className={`relative w-full bg-bad ${rest > 0 ? "" : "rounded-t-[4px]"}`} style={{ height: severe }} />}
                </button>
              );
            })}
          </div>
          <div className="mt-1.5 flex justify-between text-[0.7rem] text-ink-faint" aria-hidden>
            <span>{hours[0] ? fmt.format(new Date(hours[0][0] * 1000)) : ""}</span><span>Now</span>
          </div>
        </div>
      </div>
      <figcaption className="mt-3 flex gap-4 text-xs text-ink-soft">
        <span className="inline-flex items-center gap-1.5"><span className="size-2.5 rounded-sm bg-bad" aria-hidden /> High and critical</span>
        <span className="inline-flex items-center gap-1.5"><span className="size-2.5 rounded-sm bg-[#7b8794]" aria-hidden /> Low and medium</span>
      </figcaption>
    </figure>
  );
}

/** Evidence as a short definition list: arrays joined, nested objects flattened one level. */
export function Evidence({ data }: { data: Record<string, unknown> }) {
  const entries = Object.entries(data ?? {});
  if (entries.length === 0) return null;
  const iso = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/;
  const show = (v: unknown): string => {
    if (Array.isArray(v)) return v.length ? v.map(show).join(", ") : "none";
    if (v && typeof v === "object") return Object.entries(v as Record<string, unknown>).map(([k, x]) => `${label(k).toLowerCase()} ${show(x)}`).join(", ");
    if (typeof v === "string" && iso.test(v)) return dateTime(v);
    if (typeof v === "number") return v.toLocaleString("en-IN");
    return String(v);
  };
  const WORDS: Record<string, string> = { ip: "IP", ips: "IPs", mfa: "MFA", km: "km", kmh: "km/h", sod: "SoD" };
  const label = (k: string) => {
    const words = k.replace(/([A-Z])/g, " $1").toLowerCase().split(" ").map((w) => WORDS[w] ?? w);
    const out = words.join(" ");
    return /^[a-z]/.test(out) ? out[0].toUpperCase() + out.slice(1) : out;
  };
  return (
    <dl className="mt-2 grid gap-x-4 gap-y-1 text-[0.8125rem] sm:grid-cols-[10rem_1fr]">
      {entries.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-ink-faint">{label(k)}</dt>
          <dd className="min-w-0 break-words">{show(v)}</dd>
        </div>
      ))}
    </dl>
  );
}
