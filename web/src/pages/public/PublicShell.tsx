import { useEffect, useState, type ReactNode } from "react";
import { get, type SignInOptions } from "../../lib/api";
import { Mark } from "../../components/Wordmark";

/** Sign-in, activation and other pages people see before they're signed in. Branded with the organisation's name. */
export function PublicShell({ children, wide = false }: { children: ReactNode; wide?: boolean }) {
  const [org, setOrg] = useState<string | null>(null);
  useEffect(() => {
    get<SignInOptions>("/api/session/options").then((o) => setOrg(o.orgName && o.orgName !== "your organisation" ? o.orgName : null)).catch(() => {});
  }, []);
  return (
    <div className="flex min-h-screen flex-col bg-page">
      <div aria-hidden className="h-1 bg-verdigris" />
      <main className="flex flex-1 items-start justify-center px-4 pb-12 pt-10 sm:pt-[9vh]">
        <div className={`w-full ${wide ? "max-w-3xl" : "max-w-[26rem]"}`}>
          <a href="/" className="mb-6 flex items-center justify-center gap-2.5" aria-label={`${org ?? "Janus"} sign-in`}>
            <Mark className="size-8 text-verdigris" />
            <span className="text-lg font-bold tracking-[-0.01em]">{org ?? "Janus"}</span>
          </a>
          {children}
        </div>
      </main>
      <footer className="flex justify-center gap-1.5 pb-6 text-xs text-ink-faint">
        {org ? <>Single sign-on for {org}, secured by Janus</> : "Secured by Janus"}
      </footer>
    </div>
  );
}
