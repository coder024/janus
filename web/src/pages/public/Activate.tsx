import { useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router";
import { ApiError, get, post } from "../../lib/api";
import { ErrorNote, Loading } from "../../components/ui";
import { PublicShell } from "./PublicShell";

export function Activate({ reset = false }: { reset?: boolean }) {
  const [params] = useSearchParams();
  const token = params.get("token") ?? "";
  const [info, setInfo] = useState<{ username: string; displayName: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [p1, setP1] = useState("");
  const [p2, setP2] = useState("");
  const [busy, setBusy] = useState(false);
  const navigate = useNavigate();

  useEffect(() => {
    get<{ username: string; displayName: string }>(`/api/session/activation?token=${encodeURIComponent(token)}${reset ? "&purpose=PASSWORD_RESET" : ""}`)
      .then(setInfo).catch((e) => setError(e instanceof ApiError ? e.problem.detail : "This link didn't work."));
  }, [token, reset]);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (p1 !== p2) { setError("The two passwords don't match."); return; }
    setBusy(true);
    setError(null);
    try {
      await post(reset ? "/api/session/password-reset/confirm" : "/api/session/activation", { token, password: p1 });
      navigate(reset ? "/login?reset=1" : "/login?activated=1", { replace: true });
    } catch (err) {
      setError(err instanceof ApiError ? err.problem.detail : "Couldn't set your password.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <PublicShell>
      <div className="sheet px-6 py-7 shadow-[0_8px_24px_rgb(16_24_40/0.06)] sm:px-8">
        <h1 className="text-[1.3rem] font-semibold tracking-[-0.015em]">{reset ? "Choose a new password" : "Set up your account"}</h1>
        {!info && !error && <Loading />}
        {info && (
          <form className="mt-5 grid gap-4" onSubmit={submit}>
            <p className="text-sm text-ink-soft">
              {reset ? <>New password for </> : <>Welcome, {info.displayName}. Choose a password for </>}
              <strong className="text-ink">{info.username}</strong>.{reset && " You'll be signed out on your other devices."}
            </p>
            <label className="field">New password
              <input type="password" autoComplete="new-password" minLength={12} required value={p1} onChange={(e) => setP1(e.target.value)} />
              <span className="hint">At least 12 characters. A short sentence is easy to remember and hard to guess.</span>
            </label>
            <label className="field">Repeat password
              <input type="password" autoComplete="new-password" required value={p2} onChange={(e) => setP2(e.target.value)} />
            </label>
            <button className="btn btn-primary h-10" disabled={busy}>{busy ? "Saving" : reset ? "Change password" : "Set password"}</button>
          </form>
        )}
        {error && <div className="mt-4"><ErrorNote message={error} /></div>}
      </div>
    </PublicShell>
  );
}
