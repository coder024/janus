import { useState } from "react";
import QRCode from "qrcode";
import { CheckCircle2, Fingerprint, Trash2 } from "lucide-react";
import { ApiError, del, get, post, type Passkey } from "../../lib/api";
import { addPasskey, deviceName, passkeyMessage, passkeysSupported } from "../../lib/passkeys";
import { useLoad } from "../../lib/useLoad";
import { dateTime } from "../../lib/format";
import { useSession } from "../../lib/session";
import { ErrorNote, Loading, Notice, PageHeader, Section, SignInResult } from "../../components/ui";

export function Security() {
  const { me, refresh } = useSession();
  const signIns = useLoad(() => get<{ at: string; result: string; ip: string; app: string; reason: string }[]>("/api/me/sign-ins"));
  return (
    <>
      <PageHeader title="Security" intro="Your sign-in methods and recent activity. If you see a sign-in you don't recognise, change your password and tell your IT team." />
      <Section title="Passkeys" className="mb-6"><Passkeys onChange={refresh} /></Section>
      <div className="grid gap-6 lg:grid-cols-2">
        <Section title="Authenticator app">
          <div className="px-4 py-4">{me?.mfaEnrolled
            ? <p className="flex items-center gap-2"><CheckCircle2 className="size-5 text-ok" aria-hidden /> Set up. To move it to a new phone, ask your IT team to reset it.</p>
            : <EnrollMfa onDone={refresh} />}</div>
        </Section>
        <Section title="Password"><ChangePassword /></Section>
      </div>
      <Section title="Recent sign-ins" className="mt-6">
        {!signIns.data ? <Loading /> : (
          <div className="overflow-x-auto"><table className="table">
            <thead><tr><th>When</th><th>Application</th><th>Result</th><th>IP address</th></tr></thead>
            <tbody>{signIns.data.map((s, i) => (
              <tr key={i}><td>{dateTime(s.at)}</td><td>{s.app}</td><td><SignInResult result={s.result} /></td><td className="mono">{s.ip}</td></tr>
            ))}</tbody>
          </table></div>
        )}
      </Section>
    </>
  );
}

function EnrollMfa({ onDone }: { onDone: () => void }) {
  const [setup, setSetup] = useState<{ secret: string; qr: string } | null>(null);
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [ok, setOk] = useState(false);
  async function start() {
    const e = await post<{ secret: string; uri: string }>("/api/me/mfa/enroll");
    setSetup({ secret: e.secret, qr: await QRCode.toDataURL(e.uri, { margin: 1, width: 176 }) });
  }
  async function verify(ev: React.FormEvent) {
    ev.preventDefault();
    try { await post("/api/me/mfa/enroll/verify", { code }); setOk(true); onDone(); }
    catch (e) { setError(e instanceof ApiError ? e.problem.detail : "That didn't work."); }
  }
  if (ok) return <Notice tone="ok">Your authenticator app is set up.</Notice>;
  if (!setup) return (
    <div><p className="text-ink-soft">Add a second step to your sign-in. Some applications and policies require it.</p>
      <button className="btn btn-primary mt-3" onClick={start}>Set up authenticator</button></div>
  );
  return (
    <form onSubmit={verify} className="grid gap-3">
      <div className="flex items-center gap-4">
        <img src={setup.qr} alt="QR code for your authenticator app" className="size-32 rounded border border-rule" />
        <p className="text-sm text-ink-soft">Scan with your authenticator app, or enter <code className="mono block break-all text-ink">{setup.secret}</code></p>
      </div>
      <label className="field">6-digit code<input className="mono" inputMode="numeric" value={code} onChange={(e) => setCode(e.target.value)} required /></label>
      <button className="btn btn-primary justify-self-start">Verify</button>
      <ErrorNote message={error} />
    </form>
  );
}

function ChangePassword() {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null); setMsg(null);
    try { await post("/api/me/password", { currentPassword: current, newPassword: next }); setMsg("Password changed."); setCurrent(""); setNext(""); }
    catch (err) { setError(err instanceof ApiError ? err.problem.detail : "Couldn't change your password."); }
  }
  return (
    <form onSubmit={submit} className="grid gap-3 px-4 py-4">
      <label className="field">Current password<input type="password" autoComplete="current-password" required value={current} onChange={(e) => setCurrent(e.target.value)} /></label>
      <label className="field">New password<input type="password" autoComplete="new-password" minLength={12} required value={next} onChange={(e) => setNext(e.target.value)} />
        <span className="hint">At least 12 characters.</span></label>
      <button className="btn btn-quiet justify-self-start">Change password</button>
      {msg && <Notice tone="ok">{msg}</Notice>}
      <ErrorNote message={error} />
    </form>
  );
}

function Passkeys({ onChange }: { onChange: () => void }) {
  const list = useLoad(() => get<Passkey[]>("/api/me/passkeys"));
  const [name, setName] = useState(deviceName());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function add(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try { await addPasskey(name); list.reload(); onChange(); }
    catch (err) { setError(err instanceof ApiError ? err.problem.detail : passkeyMessage(err)); }
    finally { setBusy(false); }
  }
  async function remove(p: Passkey) {
    if (!confirm(`Remove "${p.name}"? You won't be able to sign in with it any more.`)) return;
    await del(`/api/me/passkeys/${encodeURIComponent(p.id)}`);
    list.reload();
  }
  return (
    <div className="px-4 py-4">
      <p className="max-w-[68ch] text-ink-soft">
        Sign in with your fingerprint, face or device PIN instead of a password. A passkey also counts as the second step
        when a policy asks for one, and it can't be phished: it only works on this site.
      </p>
      {list.data && list.data.length > 0 && (
        <ul className="mt-4 divide-y divide-rule-soft rounded border border-rule">
          {list.data.map((p) => (
            <li key={p.id} className="flex items-center gap-3 px-3 py-2.5">
              <Fingerprint className="size-5 text-verdigris" aria-hidden />
              <div className="min-w-0 flex-1">
                <p className="font-semibold">{p.name}</p>
                <p className="text-sm text-ink-faint">Added {dateTime(p.createdAt)}, {p.lastUsedAt ? `last used ${dateTime(p.lastUsedAt)}` : "not used yet"}</p>
              </div>
              <button className="btn btn-quiet btn-sm" onClick={() => remove(p)} aria-label={`Remove ${p.name}`}><Trash2 className="size-4" aria-hidden /> Remove</button>
            </li>
          ))}
        </ul>
      )}
      {passkeysSupported() ? (
        <form onSubmit={add} className="mt-4 flex flex-wrap items-end gap-3">
          <label className="field w-64">Name it after the device<input value={name} maxLength={100} onChange={(e) => setName(e.target.value)} required /></label>
          <button className="btn btn-primary" disabled={busy}>{busy ? "Waiting for your device" : "Add a passkey"}</button>
        </form>
      ) : <p className="mt-4 text-sm text-ink-faint">This browser can't create passkeys.</p>}
      {error && <div className="mt-3"><ErrorNote message={error} /></div>}
    </div>
  );
}
