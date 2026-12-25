import { Children, useEffect, useRef, type ReactNode } from "react";
import { Link } from "react-router";
import { AlertTriangle, Ban, CheckCircle2, ChevronRight, Clock, Info, LoaderCircle, ShieldAlert, ShieldCheck, X, XCircle } from "lucide-react";
import type { Risk } from "../lib/api";

export type Crumb = { to: string; label: string };

/** Where this page sits: "People / Dev Malhotra". The last part is the page itself. */
export function Breadcrumbs({ items }: { items: Crumb[] }) {
  return (
    <nav aria-label="Breadcrumb" className="mb-2">
      <ol className="flex flex-wrap items-center gap-1.5 text-[0.8125rem] text-ink-faint">
        {items.map((c) => (
          <li key={c.to} className="flex items-center gap-1.5">
            <Link to={c.to} className="font-medium text-ink-soft hover:text-verdigris hover:underline">{c.label}</Link>
            <ChevronRight className="size-3.5" aria-hidden />
          </li>
        ))}
      </ol>
    </nav>
  );
}

export function PageHeader({ title, intro, actions, crumbs, meta }: {
  title: ReactNode; intro?: ReactNode; actions?: ReactNode; crumbs?: Crumb[]; meta?: ReactNode;
}) {
  return (
    <header className="mb-6">
      {crumbs && <Breadcrumbs items={crumbs} />}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0 max-w-3xl">
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-[1.5rem] font-semibold leading-tight tracking-[-0.018em]">{title}</h1>
            {meta}
          </div>
          {intro && <p className="mt-1 max-w-[70ch] leading-relaxed text-ink-soft">{intro}</p>}
        </div>
        {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
      </div>
    </header>
  );
}

export function Section({ title, aside, children, className = "", description }: {
  title: string; aside?: ReactNode; children: ReactNode; className?: string; description?: ReactNode;
}) {
  return (
    <section className={`sheet overflow-hidden ${className}`}>
      <div className="flex items-center justify-between gap-3 border-b border-rule px-4 py-3">
        <div className="min-w-0">
          <h2 className="text-[0.875rem] font-semibold">{title}</h2>
          {description && <p className="mt-0.5 text-xs text-ink-faint">{description}</p>}
        </div>
        {aside}
      </div>
      {children}
    </section>
  );
}

type Tone = "ok" | "warn" | "bad" | "info" | "muted";
const toneClass: Record<Tone, string> = {
  ok: "text-ok bg-[#e7f3ec]", warn: "text-warn bg-[#fbf1df]", bad: "text-bad bg-[#fbeceb]",
  info: "text-info bg-[#e8eff8]", muted: "text-ink-soft bg-rule-soft",
};
const toneIcon: Record<Tone, typeof Info> = { ok: CheckCircle2, warn: AlertTriangle, bad: XCircle, info: Info, muted: Clock };

/** A status label: always an icon and a word, never colour alone. */
export function Tag({ tone, children, icon }: { tone: Tone; children: ReactNode; icon?: typeof Info }) {
  const Icon = icon ?? toneIcon[tone];
  return (
    <span className={`inline-flex items-center gap-1 whitespace-nowrap rounded-full px-2 py-[0.1rem] text-[0.72rem] font-semibold ${toneClass[tone]}`}>
      <Icon className="size-3.5" aria-hidden /> {children}
    </span>
  );
}

export function IdentityStatus({ status }: { status: string }) {
  const map: Record<string, [Tone, string]> = {
    ACTIVE: ["ok", "Active"], STAGED: ["info", "Starts soon"], SUSPENDED: ["warn", "Suspended"], TERMINATED: ["muted", "Left"],
  };
  const [tone, label] = map[status] ?? ["muted", status];
  return <Tag tone={tone}>{label}</Tag>;
}

export function RiskTag({ risk }: { risk: Risk | null | undefined }) {
  if (!risk) return <span className="text-ink-faint">-</span>;
  if (risk === "HIGH") return <Tag tone="bad" icon={ShieldAlert}>High</Tag>;
  if (risk === "MEDIUM") return <Tag tone="warn" icon={ShieldAlert}>Medium</Tag>;
  return <Tag tone="muted" icon={ShieldCheck}>Low</Tag>;
}

export function SignInResult({ result }: { result: string }) {
  const map: Record<string, [Tone, string, typeof Info?]> = {
    SUCCESS: ["ok", "Signed in"], FAILURE: ["bad", "Wrong password"], MFA_REQUIRED: ["info", "MFA asked", ShieldCheck],
    MFA_FAILED: ["bad", "Wrong code"], BLOCKED: ["bad", "Blocked", Ban], NOT_ASSIGNED: ["warn", "Not assigned", Ban],
  };
  const [tone, label, icon] = map[result] ?? ["muted", result];
  return <Tag tone={tone} icon={icon}>{label}</Tag>;
}

export function RequestStatus({ status }: { status: string }) {
  const map: Record<string, [Tone, string]> = {
    PENDING: ["info", "Waiting"], APPROVED: ["ok", "Approved"], DENIED: ["bad", "Denied"], CANCELLED: ["muted", "Cancelled"], FAILED: ["bad", "Couldn't grant"],
  };
  const [tone, label] = map[status] ?? ["muted", status];
  return <Tag tone={tone}>{label}</Tag>;
}

export function SourceLabel({ source }: { source: string }) {
  const label: Record<string, string> = { BIRTHRIGHT: "Birthright", REQUEST: "Requested", MANUAL: "Assigned", SCIM: "From SCIM" };
  return <span className="text-ink-soft">{label[source] ?? source}</span>;
}

export function Empty({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="px-6 py-10 text-center">
      <p className="font-semibold">{title}</p>
      {children && <p className="mx-auto mt-1 max-w-md text-sm leading-relaxed text-ink-soft">{children}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function ErrorNote({ message }: { message: string | null | undefined }) {
  if (!message) return null;
  return (
    <p role="alert" className="flex items-start gap-2 rounded-md border border-[#ecc8c4] bg-[#fdf3f2] px-3 py-2 text-sm text-bad">
      <XCircle className="mt-0.5 size-4 shrink-0" aria-hidden /> {message}
    </p>
  );
}

export function Notice({ tone = "info", children }: { tone?: "info" | "warn" | "ok"; children: ReactNode }) {
  const cls = tone === "warn" ? "border-[#ead3a8] bg-[#fdf6e9]" : tone === "ok" ? "border-[#bfdccb] bg-[#eef7f1]" : "border-[#c9d8ea] bg-[#f0f5fb]";
  const Icon = tone === "warn" ? AlertTriangle : tone === "ok" ? CheckCircle2 : Info;
  return (
    <div className={`flex items-start gap-2 rounded-md border px-3 py-2.5 text-sm leading-relaxed ${cls}`}>
      <Icon className={`mt-0.5 size-4 shrink-0 ${tone === "warn" ? "text-warn" : tone === "ok" ? "text-ok" : "text-info"}`} aria-hidden />
      <div>{children}</div>
    </div>
  );
}

export function Loading({ label = "Loading" }: { label?: string }) {
  return (
    <div className="flex items-center gap-2 px-4 py-8 text-sm text-ink-faint" role="status">
      <LoaderCircle className="size-4 animate-spin" aria-hidden /> {label}
    </div>
  );
}

/** A modal dialog built on <dialog>: focus is trapped and Esc closes it. */
export function Modal({ open, title, onClose, children, wide = false }: { open: boolean; title: string; onClose: () => void; children: ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) d.showModal();
    if (!open && d.open) d.close();
  }, [open]);
  return (
    <dialog ref={ref} onClose={onClose} onCancel={onClose}
            className={`m-auto w-[calc(100%-2rem)] ${wide ? "max-w-2xl" : "max-w-lg"} rounded-xl border border-rule bg-sheet p-0 text-ink shadow-2xl backdrop:bg-[rgb(20_28_34/0.4)]`}>
      {open && (
        <div>
          <div className="flex items-center justify-between border-b border-rule px-5 py-3.5">
            <h2 className="text-[0.95rem] font-semibold">{title}</h2>
            <button onClick={onClose} className="rounded p-1 text-ink-soft hover:bg-rule-soft" aria-label="Close"><X className="size-5" /></button>
          </div>
          <div className="max-h-[75vh] overflow-y-auto px-5 py-5">{children}</div>
        </div>
      )}
    </dialog>
  );
}

export function Pager({ page, size, total, onPage }: { page: number; size: number; total: number; onPage: (p: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / size));
  if (pages <= 1) return null;
  return (
    <div className="flex items-center justify-between border-t border-rule px-4 py-2.5 text-sm text-ink-soft">
      <span>Page {page + 1} of {pages} · {total.toLocaleString("en-IN")} total</span>
      <div className="flex gap-2">
        <button className="btn btn-quiet btn-sm" disabled={page === 0} onClick={() => onPage(page - 1)}>Previous</button>
        <button className="btn btn-quiet btn-sm" disabled={page + 1 >= pages} onClick={() => onPage(page + 1)}>Next</button>
      </div>
    </div>
  );
}

/** Key figures in one strip, divided by rules, rather than a row of separate cards. */
export function StatStrip({ children }: { children: ReactNode }) {
  const cols = Children.toArray(children).length >= 5 ? "xl:grid-cols-5" : "xl:grid-cols-4";
  return <div className={`sheet grid divide-y divide-rule-soft sm:grid-cols-2 sm:divide-y-0 ${cols} xl:divide-x [&>*]:sm:border-rule-soft`}>{children}</div>;
}

export function Stat({ label, value, note, tone, to }: { label: string; value: ReactNode; note?: ReactNode; tone?: "bad" | "warn"; to?: string }) {
  const body = (
    <>
      <p className="text-[0.78rem] font-medium text-ink-soft">{label}</p>
      <p className={`num mt-1.5 text-[1.75rem] font-semibold leading-none tracking-[-0.02em] ${tone === "bad" ? "text-bad" : tone === "warn" ? "text-warn" : ""}`}>{value}</p>
      {note && <p className="mt-2 text-xs text-ink-faint">{note}</p>}
    </>
  );
  return to
    ? <Link to={to} className="block px-5 py-4 hover:bg-[#fafbfb]">{body}</Link>
    : <div className="px-5 py-4">{body}</div>;
}

export function Copyable({ value, label }: { value: string; label?: string }) {
  return (
    <span className="inline-flex max-w-full items-center gap-2">
      <code className="mono truncate rounded bg-rule-soft px-1.5 py-0.5">{value}</code>
      <button type="button" className="text-xs font-semibold text-verdigris hover:underline"
              onClick={() => navigator.clipboard?.writeText(value)} aria-label={`Copy ${label ?? "value"}`}>Copy</button>
    </span>
  );
}
