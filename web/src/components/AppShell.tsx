import { useEffect, useRef, useState } from "react";
import { Link, NavLink, Outlet, useNavigate } from "react-router";
import {
  AppWindow, BadgeCheck, Bot, ChevronDown, ClipboardCheck, Gauge, KeyRound, LayoutGrid, LogOut, Menu, ScrollText, Search, Settings2, ShieldCheck,
  Cable, Radar, ScanSearch, Siren, SlidersHorizontal, UserRound, Users, UsersRound, Workflow, X,
} from "lucide-react";
import { get, type SignInOptions } from "../lib/api";
import { useSession } from "../lib/session";
import { Mark } from "./Wordmark";
import { CommandPalette, type PageLink } from "./CommandPalette";

const mine = [
  { to: "/", label: "My apps", icon: LayoutGrid, end: true },
  { to: "/requests", label: "Request access", icon: KeyRound },
  { to: "/approvals", label: "Approvals", icon: ClipboardCheck },
  { to: "/reviews", label: "Access reviews", icon: ShieldCheck },
  { to: "/team", label: "My team", icon: UsersRound, managerOnly: true },
  { to: "/security", label: "Security", icon: UserRound },
];

const admin = [
  { to: "/admin", label: "Overview", icon: Gauge, end: true },
  { to: "/admin/identities", label: "People", icon: Users },
  { to: "/admin/applications", label: "Applications", icon: AppWindow },
  { to: "/admin/workloads", label: "Workloads and agents", icon: Bot },
  { to: "/admin/lifecycle", label: "Lifecycle", icon: Workflow },
  { to: "/admin/policies", label: "Conditional Access", icon: SlidersHorizontal },
  { to: "/admin/governance", label: "Governance", icon: ClipboardCheck },
  { to: "/admin/logs", label: "Sign-ins and audit", icon: ScrollText },
  { to: "/admin/compliance", label: "Compliance", icon: BadgeCheck },
  { to: "/admin/settings", label: "Settings", icon: Settings2 },
];

const secops = [
  { to: "/admin/security", label: "Threat overview", icon: Radar, end: true },
  { to: "/admin/security/incidents", label: "Incidents", icon: Siren },
  { to: "/admin/security/detections", label: "Detections", icon: ScanSearch },
  { to: "/admin/security/integrations", label: "SIEM and signals", icon: Cable },
];

export function initials(name: string) {
  const parts = name.trim().split(/\s+/);
  return ((parts[0]?.[0] ?? "") + (parts.length > 1 ? parts[parts.length - 1][0] : "")).toUpperCase();
}

export function Avatar({ name, size = "md" }: { name: string; size?: "sm" | "md" }) {
  return (
    <span aria-hidden className={`inline-flex shrink-0 items-center justify-center rounded-full bg-[#dfe9e7] font-semibold text-verdigris-deep ${
      size === "sm" ? "size-7 text-[0.7rem]" : "size-8 text-xs"}`}>{initials(name)}</span>
  );
}

function NavItem({ to, label, icon: Icon, end, onClick }: { to: string; label: string; icon: typeof Gauge; end?: boolean; onClick?: () => void }) {
  return (
    <NavLink to={to} end={end} onClick={onClick}
             className={({ isActive }) => `relative flex items-center gap-2.5 rounded-md px-2.5 py-[0.4rem] text-[0.8125rem] font-medium ${
               isActive ? "bg-verdigris-wash text-verdigris-deep before:absolute before:-left-3 before:inset-y-1 before:w-[3px] before:rounded-r before:bg-verdigris"
                        : "text-ink-soft hover:bg-rule-soft hover:text-ink"}`}>
      {({ isActive }) => <><Icon className={`size-4 shrink-0 ${isActive ? "text-verdigris" : "text-ink-faint"}`} aria-hidden /> {label}</>}
    </NavLink>
  );
}

function UserMenu() {
  const { me, signOut } = useSession();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const off = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); };
    document.addEventListener("mousedown", off);
    return () => document.removeEventListener("mousedown", off);
  }, []);
  if (!me) return null;
  return (
    <div ref={ref} className="relative">
      <button onClick={() => setOpen(!open)} aria-expanded={open} aria-haspopup="menu"
              className="flex items-center gap-2 rounded-md py-1 pl-1 pr-2 hover:bg-rule-soft">
        <Avatar name={me.displayName} size="sm" />
        <span className="hidden text-left leading-tight md:block">
          <span className="block text-[0.8125rem] font-semibold">{me.displayName}</span>
          <span className="block text-[0.7rem] text-ink-faint">{me.consoleRole === "ADMIN" ? "Administrator" : me.consoleRole === "AUDITOR" ? "Auditor" : "Member"}</span>
        </span>
        <ChevronDown className="size-3.5 text-ink-faint" aria-hidden />
      </button>
      {open && (
        <div role="menu" className="absolute right-0 top-full z-30 mt-1.5 w-60 rounded-lg border border-rule bg-sheet py-1.5 shadow-lg">
          <div className="border-b border-rule-soft px-3.5 pb-2.5 pt-1">
            <p className="truncate font-semibold">{me.displayName}</p>
            <p className="truncate text-xs text-ink-faint">{me.username}</p>
          </div>
          <Link role="menuitem" to="/security" onClick={() => setOpen(false)} className="flex items-center gap-2 px-3.5 py-2 text-[0.8125rem] hover:bg-rule-soft">
            <ShieldCheck className="size-4 text-ink-faint" aria-hidden /> Security and sign-in
          </Link>
          <button role="menuitem" onClick={async () => { await signOut(); navigate("/login"); }}
                  className="flex w-full items-center gap-2 px-3.5 py-2 text-left text-[0.8125rem] hover:bg-rule-soft">
            <LogOut className="size-4 text-ink-faint" aria-hidden /> Sign out
          </button>
        </div>
      )}
    </div>
  );
}

export function AppShell() {
  const { me } = useSession();
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState(false);
  const [org, setOrg] = useState<string | null>(null);

  useEffect(() => {
    get<SignInOptions>("/api/session/options").then((o) => setOrg(o.orgName && o.orgName !== "your organisation" ? o.orgName : null)).catch(() => {});
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setSearch(true); }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  if (!me) return null;
  const isAdmin = me.consoleRole === "ADMIN" || me.consoleRole === "AUDITOR";
  const close = () => setOpen(false);
  const myItems = mine.filter((m) => !m.managerOnly || me.directReports > 0);
  const pages: PageLink[] = [
    ...myItems.map((m) => ({ to: m.to, label: m.label, group: "My Access" })),
    ...(isAdmin ? admin.map((m) => ({ to: m.to, label: m.label, group: "Administration" })) : []),
    ...(isAdmin ? secops.map((m) => ({ to: m.to, label: m.label, group: "Security operations" })) : []),
  ];

  const nav = (
    <nav className="grid gap-5 px-3 py-4" aria-label="Main">
      <div className="grid gap-0.5">
        <p className="px-2.5 pb-1 text-[0.7rem] font-semibold text-ink-faint">My Access</p>
        {myItems.map((m) => <NavItem key={m.to} {...m} onClick={close} />)}
      </div>
      {isAdmin && (
        <div className="grid gap-0.5">
          <p className="px-2.5 pb-1 text-[0.7rem] font-semibold text-ink-faint">Administration{me.consoleRole === "AUDITOR" && " (read-only)"}</p>
          {admin.map((m) => <NavItem key={m.to} {...m} onClick={close} />)}
        </div>
      )}
      {isAdmin && (
        <div className="grid gap-0.5">
          <p className="px-2.5 pb-1 text-[0.7rem] font-semibold text-ink-faint">Security operations</p>
          {secops.map((m) => <NavItem key={m.to} {...m} onClick={close} />)}
        </div>
      )}
    </nav>
  );

  return (
    <div className="min-h-screen">
      <header className="sticky top-0 z-20 flex h-14 items-center gap-3 border-b border-rule bg-chrome px-3 sm:px-4">
        <button onClick={() => setOpen(true)} className="rounded-md p-1.5 text-ink-soft hover:bg-rule-soft lg:hidden" aria-label="Open menu"><Menu className="size-5" /></button>
        <Link to="/" className="flex items-center gap-2.5" aria-label="Janus home">
          <Mark className="size-7 text-verdigris" />
          <span className="text-[0.95rem] font-bold tracking-[-0.01em]">Janus</span>
        </Link>
        {org && <span className="hidden items-center border-l border-rule pl-3 text-[0.8125rem] font-medium text-ink-soft sm:flex">{org}</span>}
        <button onClick={() => setSearch(true)}
                className="ml-auto flex h-9 w-full max-w-[22rem] items-center gap-2 rounded-md border border-rule bg-sheet px-3 text-left text-[0.8125rem] text-ink-faint hover:border-[#c3ccd3] lg:ml-8 lg:mr-auto">
          <Search className="size-4" aria-hidden />
          <span className="flex-1 truncate">{isAdmin ? "Search people, apps and pages" : "Search"}</span>
          <span className="kbd hidden sm:inline">Ctrl K</span>
        </button>
        <UserMenu />
      </header>

      <div className="lg:grid lg:min-h-[calc(100vh-3.5rem)] lg:grid-cols-[15rem_1fr]">
        <aside className="hidden border-r border-rule bg-chrome lg:block">
          <div className="sticky top-14 max-h-[calc(100vh-3.5rem)] overflow-y-auto">{nav}</div>
        </aside>
        {open && (
          <div className="fixed inset-0 z-40 lg:hidden">
            <div className="absolute inset-0 bg-[rgb(20_28_34/0.4)]" onClick={close} />
            <aside className="absolute inset-y-0 left-0 w-72 overflow-y-auto bg-chrome shadow-xl">
              <div className="flex h-14 items-center justify-between border-b border-rule px-4">
                <span className="flex items-center gap-2.5"><Mark className="size-7 text-verdigris" /><span className="font-bold">Janus</span></span>
                <button onClick={close} className="rounded p-1 text-ink-soft" aria-label="Close menu"><X className="size-5" /></button>
              </div>
              {nav}
            </aside>
          </div>
        )}
        <main className="min-w-0 px-4 py-6 sm:px-8 sm:py-7">
          <div className="mx-auto max-w-[76rem]"><Outlet /></div>
        </main>
      </div>
      <CommandPalette open={search} onClose={() => setSearch(false)} pages={pages} admin={isAdmin} />
    </div>
  );
}
