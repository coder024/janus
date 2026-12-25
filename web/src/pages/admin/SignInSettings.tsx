import { useState } from "react";
import { CheckCircle2, CircleSlash, Mail, XCircle } from "lucide-react";
import { ApiError, del, get, post, put, type Page } from "../../lib/api";
import { useLoad } from "../../lib/useLoad";
import { date, dateTime } from "../../lib/format";
import { Copyable, Empty, ErrorNote, Loading, Modal, Notice, Section, Tag } from "../../components/ui";

type Provider = { id: string; name: string; kind: "MICROSOFT" | "GOOGLE" | "OIDC"; issuer: string; clientId: string; domains: string[]; trustMfa: boolean; enabled: boolean; createdAt: string };
type SamlIdp = { entityId: string; ssoUrl: string; metadataUrl: string; certificateUrl: string; certificateId: string; sha256Fingerprint: string; certificateExpires: string };

const KIND: Record<Provider["kind"], string> = { MICROSOFT: "Microsoft Entra ID", GOOGLE: "Google Workspace", OIDC: "OpenID Connect" };

export function IdentityProviders({ admin }: { admin: boolean }) {
  const list = useLoad(() => get<{ providers: Provider[]; redirectUri: string }>("/api/admin/identity-providers"));
  const [editing, setEditing] = useState<Provider | "new" | null>(null);
  return (
    <Section title="Sign in with another provider" aside={admin && <button className="btn btn-quiet btn-sm" onClick={() => setEditing("new")}>Add provider</button>}>
      <p className="max-w-[72ch] px-4 pt-4 text-sm text-ink-soft">
        People can sign in with their Microsoft or Google work account instead of a Janus password. Janus still decides
        what they get: the account must already exist here and be active, and every application's assignment and
        access policies still apply.
      </p>
      {!list.data ? <Loading /> : list.data.providers.length === 0 ? <Empty title="No providers yet" /> : (
        <div className="overflow-x-auto"><table className="table mt-3">
          <thead><tr><th>Provider</th><th>Who can use it</th><th>Their MFA</th><th>Status</th><th /></tr></thead>
          <tbody>{list.data.providers.map((p) => (
            <tr key={p.id}>
              <td><span className="font-semibold">{p.name}</span><span className="block text-xs text-ink-faint">{KIND[p.kind]}</span></td>
              <td>{p.domains.length ? p.domains.map((d) => <code key={d} className="mono mr-1">@{d}</code>) : "Anyone with an account here"}</td>
              <td>{p.trustMfa ? "Counts as MFA" : "Not trusted"}</td>
              <td>{p.enabled ? <Tag tone="ok">On</Tag> : <Tag tone="muted">Off</Tag>}</td>
              <td className="r">{admin && <button className="btn btn-quiet btn-sm" onClick={() => setEditing(p)}>Edit</button>}</td>
            </tr>
          ))}</tbody>
        </table></div>
      )}
      {list.data && (
        <div className="border-t border-rule-soft px-4 py-3 text-sm text-ink-soft">
          Redirect URI to register with the provider: <Copyable value={list.data.redirectUri} label="redirect URI" />
        </div>
      )}
      {editing && <ProviderForm provider={editing === "new" ? null : editing} onClose={() => setEditing(null)} onDone={list.reload} />}
    </Section>
  );
}

function ProviderForm({ provider, onClose, onDone }: { provider: Provider | null; onClose: () => void; onDone: () => void }) {
  const [kind, setKind] = useState<Provider["kind"]>(provider?.kind ?? "MICROSOFT");
  const [name, setName] = useState(provider?.name ?? "Microsoft");
  const [tenant, setTenant] = useState(provider?.kind === "MICROSOFT" ? provider.issuer.split("/")[3] : "");
  const [issuer, setIssuer] = useState(provider?.kind === "OIDC" ? provider.issuer : "");
  const [clientId, setClientId] = useState(provider?.clientId ?? "");
  const [clientSecret, setClientSecret] = useState("");
  const [domains, setDomains] = useState(provider?.domains.join(", ") ?? "");
  const [trustMfa, setTrustMfa] = useState(provider?.trustMfa ?? true);
  const [enabled, setEnabled] = useState(provider?.enabled ?? true);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    const body = {
      name, kind, clientId, clientSecret: clientSecret || null, trustMfa, enabled,
      issuer: kind === "MICROSOFT" ? `https://login.microsoftonline.com/${tenant.trim()}/v2.0` : kind === "GOOGLE" ? "https://accounts.google.com" : issuer,
      domains: domains.split(/[\s,]+/).filter(Boolean),
    };
    try {
      if (provider) await put(`/api/admin/identity-providers/${provider.id}`, body);
      else await post("/api/admin/identity-providers", body);
      onDone();
      onClose();
    } catch (err) {
      setError(err instanceof ApiError ? err.problem.detail : "Couldn't save.");
    }
  }
  async function remove() {
    if (!provider || !confirm(`Remove ${provider.name}? People who sign in with it will need their Janus password or a passkey.`)) return;
    await del(`/api/admin/identity-providers/${provider.id}`);
    onDone();
    onClose();
  }
  return (
    <Modal open title={provider ? `Edit ${provider.name}` : "Add a sign-in provider"} onClose={onClose} wide>
      <form onSubmit={submit} className="grid gap-4">
        <label className="field">Provider
          <select value={kind} onChange={(e) => { const k = e.target.value as Provider["kind"]; setKind(k); if (!provider) setName(k === "MICROSOFT" ? "Microsoft" : k === "GOOGLE" ? "Google" : ""); }}>
            <option value="MICROSOFT">Microsoft Entra ID</option><option value="GOOGLE">Google Workspace</option><option value="OIDC">Another OpenID Connect provider</option>
          </select>
        </label>
        <label className="field">Button label<input value={name} onChange={(e) => setName(e.target.value)} required /></label>
        {kind === "MICROSOFT" && (
          <label className="field">Directory (tenant) ID<input className="mono" value={tenant} onChange={(e) => setTenant(e.target.value)} required placeholder="00000000-0000-0000-0000-000000000000" />
            <span className="hint">From the app registration's Overview page. Only accounts in this tenant can sign in.</span></label>
        )}
        {kind === "OIDC" && <label className="field">Issuer URL<input value={issuer} onChange={(e) => setIssuer(e.target.value)} required placeholder="https://id.example.com" /></label>}
        <div className="grid gap-4 sm:grid-cols-2">
          <label className="field">Client ID<input className="mono" value={clientId} onChange={(e) => setClientId(e.target.value)} required /></label>
          <label className="field">Client secret<input type="password" autoComplete="off" value={clientSecret} onChange={(e) => setClientSecret(e.target.value)} required={!provider}
                                                       placeholder={provider ? "Unchanged" : ""} /><span className="hint">Stored encrypted.</span></label>
        </div>
        <label className="field">Allowed email domains<input value={domains} onChange={(e) => setDomains(e.target.value)} placeholder="tutorhub.in" />
          <span className="hint">Leave empty to allow any account that exists in Janus. {kind === "GOOGLE" && "Google only counts addresses it has verified."}</span></label>
        <label className="flex items-start gap-2 text-sm"><input type="checkbox" className="mt-1" checked={trustMfa} onChange={(e) => setTrustMfa(e.target.checked)} />
          <span><span className="font-semibold">Count the provider's MFA as MFA here</span><span className="block text-ink-soft">When the provider says the person used MFA (the amr claim), Janus won't ask again.</span></span></label>
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> Show on the sign-in page</label>
        <ErrorNote message={error} />
        <div className="flex justify-between gap-2">
          {provider ? <button type="button" className="btn btn-danger" onClick={remove}>Remove</button> : <span />}
          <div className="flex gap-2"><button type="button" className="btn btn-quiet" onClick={onClose}>Cancel</button><button className="btn btn-primary">Save</button></div>
        </div>
      </form>
    </Modal>
  );
}

export function SamlCertificate({ admin }: { admin: boolean }) {
  const idp = useLoad(() => get<SamlIdp>("/api/admin/saml"));
  const [rotated, setRotated] = useState(false);
  async function rotate() {
    if (!confirm("Create a new SAML signing certificate? Every SAML application must be given the new certificate, or sign-ins to it will fail.")) return;
    idp.setData(await post<SamlIdp>("/api/admin/saml/rotate"));
    setRotated(true);
  }
  return (
    <Section title="SAML identity provider" aside={admin && <button className="btn btn-quiet btn-sm" onClick={rotate}>New certificate</button>}>
      {!idp.data ? <Loading /> : (
        <dl className="grid gap-3 px-4 py-4 text-sm">
          {rotated && <Notice tone="warn">Update each SAML application with the new certificate (or have it re-read the metadata).</Notice>}
          <Item k="Metadata URL"><Copyable value={idp.data.metadataUrl} label="metadata URL" /></Item>
          <Item k="Entity ID"><code className="mono break-all">{idp.data.entityId}</code></Item>
          <Item k="SSO URL"><code className="mono break-all">{idp.data.ssoUrl}</code></Item>
          <Item k="Certificate"><a className="textlink" href={idp.data.certificateUrl}>Download (PEM)</a>, valid until {date(idp.data.certificateExpires)}</Item>
          <Item k="SHA-256 fingerprint"><code className="mono break-all text-xs">{idp.data.sha256Fingerprint}</code></Item>
        </dl>
      )}
    </Section>
  );
}

function Item({ k, children }: { k: string; children: React.ReactNode }) {
  return <div className="grid gap-1 sm:grid-cols-[10rem_1fr] sm:gap-3"><dt className="text-ink-soft">{k}</dt><dd className="min-w-0">{children}</dd></div>;
}

type EmailRow = { id: number; recipient: string; template: string; subject: string; status: "SENT" | "FAILED" | "SKIPPED"; error: string | null; at: string };

export function EmailLog({ admin }: { admin: boolean }) {
  const log = useLoad(() => get<{ enabled: boolean; from: string | null; page: Page<EmailRow> }>("/api/admin/email-log"));
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  async function test() {
    setMsg(null); setError(null);
    try { const r = await post<{ to: string }>("/api/admin/email-log/test"); setMsg(`Sent a test email to ${r.to}.`); setTimeout(log.reload, 800); }
    catch (e) { setError(e instanceof ApiError ? e.problem.detail : "Couldn't send."); }
  }
  return (
    <Section title="Email" aside={admin && log.data?.enabled && <button className="btn btn-quiet btn-sm" onClick={test}><Mail className="size-4" aria-hidden /> Send me a test</button>}>
      {!log.data ? <Loading /> : (
        <>
          <div className="px-4 pt-4">
            {log.data.enabled
              ? <p className="text-sm text-ink-soft">Janus emails activation links, password resets, approval requests and review assignments from <code className="mono">{log.data.from}</code>. Message bodies aren't kept.</p>
              : <Notice tone="warn">Email isn't set up, so activation links are shown to administrators to pass on, and people can't reset their own password. Set JANUS_SMTP_HOST and JANUS_MAIL_FROM.</Notice>}
            {msg && <div className="mt-3"><Notice tone="ok">{msg}</Notice></div>}
            <ErrorNote message={error} />
          </div>
          {log.data.page.items.length === 0 ? <Empty title="No emails yet" /> : (
            <div className="overflow-x-auto"><table className="table mt-3">
              <thead><tr><th>When</th><th>To</th><th>Subject</th><th>Result</th></tr></thead>
              <tbody>{log.data.page.items.map((r) => (
                <tr key={r.id}><td className="whitespace-nowrap">{dateTime(r.at)}</td><td>{r.recipient}</td><td>{r.subject}</td>
                  <td>{r.status === "SENT" && r.error ? <span className="inline-flex items-center gap-1 text-ink-soft" title={r.error}><Mail className="size-4" aria-hidden /> In server log</span>
                    : r.status === "SENT" ? <span className="inline-flex items-center gap-1 text-ok"><CheckCircle2 className="size-4" aria-hidden /> Sent</span>
                    : r.status === "FAILED" ? <span className="inline-flex items-center gap-1 text-bad" title={r.error ?? ""}><XCircle className="size-4" aria-hidden /> Failed</span>
                    : <span className="inline-flex items-center gap-1 text-ink-faint"><CircleSlash className="size-4" aria-hidden /> Not sent</span>}
                    {r.error && r.status === "FAILED" && <span className="block text-xs text-ink-faint">{r.error}</span>}</td></tr>
              ))}</tbody>
            </table></div>
          )}
        </>
      )}
    </Section>
  );
}
