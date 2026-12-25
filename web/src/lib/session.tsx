import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { get, post, type Me, type SessionState } from "./api";

type Session = { me: Me | null; loading: boolean; refresh: () => Promise<SessionState>; signOut: () => Promise<void> };

const Ctx = createContext<Session>({ me: null, loading: true, refresh: async () => ({ authenticated: false, me: null, pending: null, mfaMethods: [], appName: null }), signOut: async () => {} });

export function SessionProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    const s = await get<SessionState>("/api/session");
    setMe(s.me);
    setLoading(false);
    return s;
  }, []);

  const signOut = useCallback(async () => {
    await post("/api/session/logout");
    setMe(null);
  }, []);

  useEffect(() => {
    refresh().catch(() => setLoading(false));
    const onOut = () => setMe(null);
    window.addEventListener("janus:signed-out", onOut);
    return () => window.removeEventListener("janus:signed-out", onOut);
  }, [refresh]);

  return <Ctx.Provider value={{ me, loading, refresh, signOut }}>{children}</Ctx.Provider>;
}

export const useSession = () => useContext(Ctx);
