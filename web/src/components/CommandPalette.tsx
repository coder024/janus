import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router";
import { AppWindow, CornerDownLeft, FileText, Search, UserRound } from "lucide-react";
import { get, type Application, type Page } from "../lib/api";

export type PageLink = { to: string; label: string; group: string };
type Result = { key: string; to: string; label: string; detail?: string; kind: "page" | "person" | "app" };

/** Jump to any page, person or application. Opens with Ctrl+K / Cmd+K or the search box in the top bar. */
export function CommandPalette({ open, onClose, pages, admin }: { open: boolean; onClose: () => void; pages: PageLink[]; admin: boolean }) {
  const ref = useRef<HTMLDialogElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const [q, setQ] = useState("");
  const [people, setPeople] = useState<Result[]>([]);
  const [apps, setApps] = useState<Application[]>([]);
  const [active, setActive] = useState(0);
  const navigate = useNavigate();

  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) { d.showModal(); setQ(""); setActive(0); setTimeout(() => input.current?.focus(), 0); }
    if (!open && d.open) d.close();
  }, [open]);

  useEffect(() => {
    if (open && admin && apps.length === 0) get<Application[]>("/api/admin/applications").then(setApps).catch(() => {});
  }, [open, admin, apps.length]);

  useEffect(() => {
    if (!admin || q.trim().length < 2) { setPeople([]); return; }
    const t = setTimeout(() => {
      get<Page<{ id: string; displayName: string; username: string; title: string | null; department: string | null }>>(
        `/api/admin/identities?q=${encodeURIComponent(q.trim())}&size=6`)
        .then((p) => setPeople(p.items.map((i) => ({ key: i.id, to: `/admin/identities/${i.id}`, label: i.displayName,
          detail: [i.username, i.department].filter(Boolean).join(", "), kind: "person" as const }))))
        .catch(() => setPeople([]));
    }, 150);
    return () => clearTimeout(t);
  }, [q, admin]);

  const results = useMemo(() => {
    const needle = q.trim().toLowerCase();
    const pageHits: Result[] = pages.filter((p) => !needle || p.label.toLowerCase().includes(needle))
      .map((p) => ({ key: p.to, to: p.to, label: p.label, detail: p.group, kind: "page" }));
    const appHits: Result[] = needle ? apps.filter((a) => a.name.toLowerCase().includes(needle)).slice(0, 5)
      .map((a) => ({ key: a.id, to: `/admin/applications/${a.id}`, label: a.name, detail: a.clientId ? "OpenID Connect" : "Application", kind: "app" })) : [];
    return [...people, ...appHits, ...pageHits].slice(0, 12);
  }, [q, pages, apps, people]);

  function go(r: Result | undefined) {
    if (!r) return;
    onClose();
    navigate(r.to);
  }

  const icon = { page: FileText, person: UserRound, app: AppWindow };
  return (
    <dialog ref={ref} onClose={onClose} onCancel={onClose} aria-label="Search"
            className="mx-auto mt-[12vh] w-[calc(100%-2rem)] max-w-xl rounded-lg border border-rule bg-sheet p-0 text-ink shadow-2xl backdrop:bg-[rgb(20_28_34/0.4)]">
      <div className="flex items-center gap-2.5 border-b border-rule px-4">
        <Search className="size-4 text-ink-faint" aria-hidden />
        <input ref={input} value={q} onChange={(e) => { setQ(e.target.value); setActive(0); }} placeholder={admin ? "Search people, applications and pages" : "Search pages"}
               className="h-12 flex-1 bg-transparent text-[0.95rem] outline-none" aria-label="Search"
               onKeyDown={(e) => {
                 if (e.key === "ArrowDown") { e.preventDefault(); setActive((a) => Math.min(a + 1, results.length - 1)); }
                 if (e.key === "ArrowUp") { e.preventDefault(); setActive((a) => Math.max(a - 1, 0)); }
                 if (e.key === "Enter") { e.preventDefault(); go(results[active]); }
               }} />
        <span className="kbd">Esc</span>
      </div>
      <ul className="max-h-[50vh] overflow-y-auto py-1.5" role="listbox">
        {results.length === 0 && <li className="px-4 py-6 text-center text-sm text-ink-soft">Nothing matches "{q}".</li>}
        {results.map((r, i) => {
          const Icon = icon[r.kind];
          return (
            <li key={r.kind + r.key} role="option" aria-selected={i === active}>
              <button onClick={() => go(r)} onMouseMove={() => setActive(i)}
                      className={`flex w-full items-center gap-3 px-4 py-2 text-left ${i === active ? "bg-verdigris-wash" : ""}`}>
                <Icon className={`size-4 shrink-0 ${i === active ? "text-verdigris" : "text-ink-faint"}`} aria-hidden />
                <span className="min-w-0 flex-1 truncate"><span className="font-medium">{r.label}</span>
                  {r.detail && <span className="ml-2 text-xs text-ink-faint">{r.detail}</span>}</span>
                {i === active && <CornerDownLeft className="size-3.5 text-ink-faint" aria-hidden />}
              </button>
            </li>
          );
        })}
      </ul>
    </dialog>
  );
}
