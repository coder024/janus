import { useEffect, useRef, useState, type FormEvent } from "react";
import { useNavigate, useSearchParams } from "react-router";
import QRCode from "qrcode";
import { Fingerprint, KeyRound, LoaderCircle, Smartphone } from "lucide-react";
import { ApiError, get, post, type SessionState, type SignInOptions, type Step } from "../../lib/api";
import { passkeyMessage, passkeysSupported, signInWithPasskey } from "../../lib/passkeys";
import { useSession } from "../../lib/session";
import { ErrorNote, Notice } from "../../components/ui";
import { PublicShell } from "./PublicShell";

type Stage = "loading" | "password" | "MFA" | "MFA_ENROLL" | "forgot";

export function SignIn() {
  const [stage, setStage] = useState<Stage>("loading");
  const [appName, setAppName] = useState<string | null>(null);
  const [params] = useSearchParams();
  const [error, setError] = useState<string | null>(params.get("error"));
  const [busy, setBusy] = useState(false);
  const [options, setOptions] = useState<SignInOptions | null>(null);
  const [mfaMethods, setMfaMethods] = useState<string[]>(["TOTP"]);
  const { refresh } = useSession();
  const navigate = useNavigate();

  async function loadState() {
    const s = await get<SessionState>("/api/session");
    setAppName(s.appName);
    if (s.mfaMethods?.length) setMfaMethods(s.mfaMethods);
    return s;
  }

  useEffect(() => {
    get<SignInOptions>("/api/session/options").then(setOptions).catch(() => {});
    loadState().then((s) => {
      if (s.pending) setStage(s.pending);
      else if (s.authenticated && !s.appName) navigate("/", { replace: true });
      else setStage("password");
    }).catch(() => setStage("password"));
  }, [navigate]);

  async function done(step: Step) {
    if (step.next !== "DONE") {
      if (step.appName) setAppName(step.appName);
      await loadState().catch(() => {});
      setStage(step.next);
      return;
    }
    const target = step.redirect ?? "/";
    if (target.includes("/oauth2/") || target.includes("/saml2/")) {
      window.location.assign(target);
    } else {
      await refresh();
      navigate(new URL(target, window.location.origin).pathname, { replace: true });
    }
  }

  async function run(fn: () => Promise<Step>) {
    setBusy(true);
    setError(null);
    try {
      await done(await fn());
    } catch (e) {
      if (e instanceof ApiError) setError(e.problem.detail);
      else if (e instanceof TypeError) setError("Couldn't reach Janus. Check your connection.");
      else { const m = passkeyMessage(e); if (m) setError(m); }
      if (e instanceof ApiError && e.problem.code === "NO_SIGN_IN") setStage("password");
    } finally {
      setBusy(false);
    }
  }

  return (
    <PublicShell>
      <div className="sheet px-6 py-7 shadow-[0_8px_24px_rgb(16_24_40/0.06)] sm:px-8">
        <h1 className="text-[1.3rem] font-semibold tracking-[-0.015em]">
          {stage === "MFA" || stage === "MFA_ENROLL" ? "Confirm it's you" : stage === "forgot" ? "Reset your password"
            : appName ? `Sign in to ${appName}` : "Sign in"}
        </h1>
        {stage === "password" && <p className="mt-1 text-sm text-ink-soft">{appName ? "with your work account" : "Use your work account to continue"}</p>}
        {params.get("activated") && stage === "password" && (
          <div className="mt-4"><Notice tone="ok">Your password is set. Sign in to continue.</Notice></div>
        )}
        {params.get("reset") && stage === "password" && (
          <div className="mt-4"><Notice tone="ok">Your password is changed and you're signed out everywhere else. Sign in with the new one.</Notice></div>
        )}
        <div className="mt-5">
          {stage === "loading" && <LoaderCircle className="size-5 animate-spin text-ink-faint" aria-label="Loading" />}
          {stage === "password" && (
            <>
              <PasswordForm busy={busy} onSubmit={(u, p) => run(() => post<Step>("/api/session/login", { username: u, password: p }))} />
              <OtherWays options={options} busy={busy} onPasskey={() => run(signInWithPasskey)} />
            </>
          )}
          {stage === "MFA" && (
            <div className="grid gap-5">
              {mfaMethods.includes("PASSKEY") && passkeysSupported() && (
                <button className="btn btn-quiet h-10 justify-center" disabled={busy} onClick={() => run(signInWithPasskey)}>
                  <Fingerprint className="size-4" aria-hidden /> Use a passkey
                </button>
              )}
              {mfaMethods.includes("PASSKEY") && mfaMethods.includes("TOTP") && <Divider label="or" />}
              {mfaMethods.includes("TOTP") && <CodeForm busy={busy} autoFocus={!mfaMethods.includes("PASSKEY")}
                                                         onSubmit={(c) => run(() => post<Step>("/api/session/mfa", { code: c }))} />}
            </div>
          )}
          {stage === "forgot" && <Forgot onBack={() => { setStage("password"); setError(null); }} />}
          {stage === "MFA_ENROLL" && <Enroll busy={busy} onSubmit={(c) => run(() => post<Step>("/api/session/mfa/enroll/verify", { code: c }))} />}
        </div>
        {error && <div className="mt-4"><ErrorNote message={error} /></div>}
      </div>
      {stage === "password" && (
        <p className="mt-5 text-center text-sm text-ink-faint">
          {options?.passwordReset
            ? <button className="textlink" onClick={() => { setStage("forgot"); setError(null); }}>Forgot your password?</button>
            : "Forgot your password? Ask your IT team for a new activation link."}
        </p>
      )}
    </PublicShell>
  );
}

function PasswordForm({ busy, onSubmit }: { busy: boolean; onSubmit: (u: string, p: string) => void }) {
  const [u, setU] = useState("");
  const [p, setP] = useState("");
  return (
    <form className="grid gap-4" onSubmit={(e: FormEvent) => { e.preventDefault(); onSubmit(u, p); }}>
      <label className="field">Work email
        <input type="email" autoComplete="username" required autoFocus value={u} onChange={(e) => setU(e.target.value)} />
      </label>
      <label className="field">Password
        <input type="password" autoComplete="current-password" required value={p} onChange={(e) => setP(e.target.value)} />
      </label>
      <button className="btn btn-primary mt-1 h-10" disabled={busy}>{busy ? "Signing in" : "Sign in"}</button>
    </form>
  );
}

function Divider({ label }: { label: string }) {
  return (
    <div className="flex items-center gap-3 text-xs text-ink-faint" aria-hidden>
      <span className="h-px flex-1 bg-rule" />{label}<span className="h-px flex-1 bg-rule" />
    </div>
  );
}

const PROVIDER_LABEL: Record<string, string> = { MICROSOFT: "Microsoft", GOOGLE: "Google" };

function ProviderMark({ kind }: { kind: string }) {
  if (kind === "MICROSOFT") {
    return (
      <svg viewBox="0 0 16 16" className="size-4" aria-hidden>
        <rect x="0" y="0" width="7.4" height="7.4" fill="#f25022" /><rect x="8.6" y="0" width="7.4" height="7.4" fill="#7fba00" />
        <rect x="0" y="8.6" width="7.4" height="7.4" fill="#00a4ef" /><rect x="8.6" y="8.6" width="7.4" height="7.4" fill="#ffb900" />
      </svg>
    );
  }
  if (kind === "GOOGLE") {
    return (
      <svg viewBox="0 0 18 18" className="size-4" aria-hidden>
        <path fill="#4285F4" d="M17.64 9.2c0-.64-.06-1.25-.16-1.84H9v3.48h4.84a4.14 4.14 0 0 1-1.8 2.72v2.26h2.92c1.7-1.57 2.68-3.88 2.68-6.62z" />
        <path fill="#34A853" d="M9 18c2.43 0 4.47-.8 5.96-2.18l-2.92-2.26c-.8.54-1.84.86-3.04.86-2.34 0-4.32-1.58-5.03-3.7H.96v2.33A9 9 0 0 0 9 18z" />
        <path fill="#FBBC05" d="M3.97 10.72A5.4 5.4 0 0 1 3.68 9c0-.6.1-1.18.29-1.72V4.95H.96A9 9 0 0 0 0 9c0 1.45.35 2.83.96 4.05l3.01-2.33z" />
        <path fill="#EA4335" d="M9 3.58c1.32 0 2.5.45 3.44 1.35l2.58-2.58A9 9 0 0 0 .96 4.95l3.01 2.33C4.68 5.16 6.66 3.58 9 3.58z" />
      </svg>
    );
  }
  return <KeyRound className="size-4" aria-hidden />;
}

function OtherWays({ options, busy, onPasskey }: { options: SignInOptions | null; busy: boolean; onPasskey: () => void }) {
  const providers = options?.providers ?? [];
  const passkeys = passkeysSupported();
  if (!passkeys && providers.length === 0) return null;
  return (
    <div className="mt-5 grid gap-2.5">
      <Divider label="or" />
      {passkeys && (
        <button className="btn btn-quiet h-10 justify-center" disabled={busy} onClick={onPasskey}>
          <Fingerprint className="size-4" aria-hidden /> Sign in with a passkey
        </button>
      )}
      {providers.map((p) => (
        <a key={p.id} className="btn btn-quiet h-10 justify-center" href={`/federation/${p.id}/start`}>
          <ProviderMark kind={p.kind} /> Sign in with {PROVIDER_LABEL[p.kind] ?? p.name}
        </a>
      ))}
    </div>
  );
}

function Forgot({ onBack }: { onBack: () => void }) {
  const [u, setU] = useState("");
  const [sent, setSent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await post("/api/session/password-reset", { username: u });
      setSent(true);
    } catch (err) {
      setError(err instanceof ApiError ? err.problem.detail : "Couldn't reach Janus. Check your connection.");
    } finally {
      setBusy(false);
    }
  }
  if (sent) {
    return (
      <div className="grid gap-4">
        <Notice tone="ok">If {u} has an account, a reset link is on its way. It works once, for an hour.</Notice>
        <button className="textlink justify-self-start text-sm" onClick={onBack}>Back to sign in</button>
      </div>
    );
  }
  return (
    <form className="grid gap-4" onSubmit={submit}>
      <p className="text-sm text-ink-soft">Enter your work email and we'll send you a link to choose a new password.</p>
      <label className="field">Work email
        <input type="email" autoComplete="username" required autoFocus value={u} onChange={(e) => setU(e.target.value)} />
      </label>
      <button className="btn btn-primary h-10" disabled={busy}>{busy ? "Sending" : "Email me a link"}</button>
      {error && <ErrorNote message={error} />}
      <button type="button" className="textlink justify-self-start text-sm" onClick={onBack}>Back to sign in</button>
    </form>
  );
}

function CodeForm({ busy, onSubmit, autoFocus = true, label = "Enter the 6-digit code from your authenticator app." }: { busy: boolean; onSubmit: (c: string) => void; label?: string; autoFocus?: boolean }) {
  const [code, setCode] = useState("");
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => { if (autoFocus) ref.current?.focus(); }, [autoFocus]);
  return (
    <form className="grid gap-4" onSubmit={(e) => { e.preventDefault(); onSubmit(code); }}>
      <p className="flex items-start gap-2 text-sm leading-relaxed text-ink-soft"><Smartphone className="mt-0.5 size-4 shrink-0" aria-hidden /> {label}</p>
      <label className="field">Code
        <input ref={ref} inputMode="numeric" autoComplete="one-time-code" pattern="[0-9 ]{6,7}" maxLength={7} required
               className="mono !text-lg tracking-[0.3em]" value={code} onChange={(e) => setCode(e.target.value)} />
      </label>
      <button className="btn btn-primary h-10" disabled={busy || code.replace(/\s/g, "").length !== 6}>{busy ? "Checking" : "Verify"}</button>
    </form>
  );
}

function Enroll({ busy, onSubmit }: { busy: boolean; onSubmit: (c: string) => void }) {
  const [secret, setSecret] = useState<string | null>(null);
  const [qr, setQr] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    post<{ secret: string; uri: string }>("/api/session/mfa/enroll").then(async (e) => {
      setSecret(e.secret);
      setQr(await QRCode.toDataURL(e.uri, { margin: 1, width: 192, color: { dark: "#172026", light: "#ffffff" } }));
    }).catch((e) => setError(e instanceof ApiError ? e.problem.detail : "Couldn't start set-up."));
  }, []);
  if (error) return <ErrorNote message={error} />;
  if (!secret) return <LoaderCircle className="size-5 animate-spin text-ink-faint" aria-label="Loading" />;
  return (
    <div className="grid gap-5">
      <p className="text-sm leading-relaxed text-ink-soft">
        Your organisation requires a second step here. Scan this code with an authenticator app
        (Microsoft Authenticator, Google Authenticator, 1Password and others work).
      </p>
      <div className="flex items-center gap-4">
        {qr && <img src={qr} alt="QR code for your authenticator app" className="size-36 rounded border border-rule" />}
        <div className="min-w-0 text-sm">
          <p className="flex items-center gap-1.5 font-semibold"><KeyRound className="size-4" aria-hidden /> Can't scan?</p>
          <p className="mt-1 text-ink-soft">Enter this key instead:</p>
          <code className="mono mt-1 block break-all rounded bg-rule-soft px-2 py-1">{secret.match(/.{1,4}/g)?.join(" ")}</code>
        </div>
      </div>
      <CodeForm busy={busy} onSubmit={onSubmit} label="Then enter the 6-digit code the app shows." />
    </div>
  );
}
