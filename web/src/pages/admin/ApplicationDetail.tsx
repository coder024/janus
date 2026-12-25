import { useState } from "react";
import { Link, useParams } from "react-router";
import { KeyRound } from "lucide-react";
import { ApiError, get, post, put, type Application, type Entitlement, type Grant } from "../../lib/api";
import { useLoad } from "../../lib/useLoad";
import { ago } from "../../lib/format";
import { useSession } from "../../lib/session";
import { Copyable, ErrorNote, Loading, Modal, Notice, PageHeader, RiskTag, Section, SourceLabel, Tag } from "../../components/ui";

type Client = { clientId: string; type: string; redirectUris: string[]; postLogoutRedirectUris: string[]; scopes: string[]; accessTokenTtl: string; refreshTokenTtl: string };
type SamlSp = { appId: string; appName: string; entityId: string; acsUrl: string; nameIdFormat: "EMAIL" | "PERSISTENT" };
type Detail = { app: Application; client: Client | null; entitlements: Entitlement[]; assignments: Grant[]; endpoints: Record<string, string>; saml: SamlSp | null };

const approval: Record<string, string> = { NONE: "No approval", MANAGER: "Manager", MANAGER_AND_OWNER: "Manager, then owner" };

export function ApplicationDetail() {
  const { id } = useParams();
  const { me } = useSession();
  const admin = me?.consoleRole === "ADMIN";
  const { data, error, reload } = useLoad(() => get<Detail>(`/api/admin/applications/${id}`), [id]);
  const [secret, setSecret] = useState<string | null>(null);
  const [registering, setRegistering] = useState(false);
  const [addingEnt, setAddingEnt] = useState(false);
  const [samlOpen, setSamlOpen] = useState(false);
  const [editingUris, setEditingUris] = useState(false);
  if (error) return <ErrorNote message={error} />;
  if (!data) return <Loading />;
  const { app, client } = data;

  return (
    <>
      <PageHeader crumbs={[{ to: "/admin/applications", label: "Applications" }]} title={app.name}
                  meta={<>{app.sensitivity === "HIGH" && <Tag tone="warn">High sensitivity</Tag>}
                    <Tag tone="muted" icon={KeyRound}>{data.saml ? "SAML 2.0" : client ? "OpenID Connect" : "No single sign-on"}</Tag></>}
                  intro={<>{app.description}{app.description && ". "}Owner: {app.ownerName ?? "nobody"}</>} />
      {secret && <div className="mb-5 grid gap-2"><Notice tone="warn">This client secret is shown once. Store it in the app's secret manager now.</Notice><Copyable value={secret} label="client secret" /></div>}

      <div className="grid gap-6 xl:grid-cols-2">
        {data.saml ? (
          <Section title="Single sign-on (SAML 2.0)" aside={admin && <button className="btn btn-quiet btn-sm" onClick={() => setSamlOpen(true)}>Edit</button>}>
            <dl className="grid gap-3 px-4 py-4 text-sm">
              <Row k="Service provider"><code className="mono block break-all">{data.saml.entityId}</code></Row>
              <Row k="Sends assertions to"><code className="mono block break-all">{data.saml.acsUrl}</code></Row>
              <Row k="NameID">{data.saml.nameIdFormat === "EMAIL" ? "Email address" : "Persistent id (doesn't change if the email does)"}</Row>
              <Row k="Attributes">email, displayName, firstName, lastName, department, groups, roles (this app's access levels)</Row>
              <Row k="Janus metadata"><Copyable value={data.endpoints.samlMetadata} label="metadata URL" /></Row>
              <Row k="Start from Janus"><Copyable value={data.endpoints.samlIdpInitiated} label="IdP-initiated URL" /></Row>
            </dl>
          </Section>
        ) : client ? (
          <Section title="Single sign-on (OpenID Connect)" aside={admin && <span className="flex gap-2">
            <button className="btn btn-quiet btn-sm" onClick={() => setEditingUris(true)}>Edit redirect URIs</button>
            {client.type === "confidential" && <button className="btn btn-quiet btn-sm" onClick={async () => { if (window.confirm("Create a new secret? The old one stops working immediately.")) setSecret((await post<{ clientSecret: string }>(`/api/admin/applications/${app.id}/client/secret`)).clientSecret); }}>New secret</button>}</span>}>
            <dl className="grid gap-3 px-4 py-4 text-sm">
              <Row k="Client id"><Copyable value={client.clientId} label="client id" /></Row>
              <Row k="Client type">{client.type === "public" ? "Public (browser or mobile app, PKCE only)" : "Confidential (server with a secret, plus PKCE)"}</Row>
              <Row k="Redirect URIs">{client.redirectUris.map((u) => <code key={u} className="mono block break-all">{u}</code>)}</Row>
              <Row k="Scopes">{client.scopes.join(" ")}</Row>
              <Row k="Token lifetimes">Access {client.accessTokenTtl.replace("PT", "").toLowerCase()}, refresh {client.refreshTokenTtl.replace("PT", "").toLowerCase()} (rotated on every use)</Row>
              <Row k="Discovery"><Copyable value={data.endpoints.discovery} label="discovery URL" /></Row>
            </dl>
          </Section>
        ) : (
          <Section title="Single sign-on">
            <div className="px-4 py-5"><p className="text-ink-soft">Not set up. Choose the protocol {app.name} supports: OpenID Connect for modern apps, SAML 2.0 for apps that only speak SAML.</p>
              {admin && (
                <div className="mt-3 flex flex-wrap gap-2">
                  <button className="btn btn-primary" onClick={() => setRegistering(true)}>Set up OpenID Connect</button>
                  <button className="btn btn-quiet" onClick={() => setSamlOpen(true)}>Set up SAML</button>
                </div>
              )}</div>
          </Section>
        )}
        <Provisioning app={app} admin={!!admin} onDone={reload} />
      </div>
      {editingUris && client && <EditRedirects appId={app.id} client={client} onClose={() => setEditingUris(false)} onDone={reload} />}

      <Section title="Access levels" className="mt-6" aside={admin && <button className="btn btn-quiet btn-sm" onClick={() => setAddingEnt(true)}>Add access level</button>}>
        <div className="overflow-x-auto"><table className="table">
          <thead><tr><th>Name</th><th>Value in tokens</th><th>Risk</th><th>Requests</th><th>Approval</th><th className="r">People</th></tr></thead>
          <tbody>{data.entitlements.map((e) => (
            <tr key={e.id}><td className="font-medium">{e.name}<span className="block text-xs font-normal text-ink-faint">{e.description}</span></td>
              <td><code className="mono">{e.value}</code></td><td><RiskTag risk={e.risk} /></td>
              <td>{e.requestable ? (e.maxDays ? `Up to ${e.maxDays} days` : "Allowed") : <span className="text-ink-faint">Admins only</span>}</td>
              <td>{approval[e.approval]}</td><td className="r num">{e.holders}</td></tr>
          ))}</tbody>
        </table></div>
      </Section>

      <Section title={`Who has access (${new Set(data.assignments.map((g) => g.identityId)).size})`} className="mt-6">
        <div className="overflow-x-auto"><table className="table">
          <thead><tr><th>Person</th><th>Access</th><th>Source</th><th>Last used</th></tr></thead>
          <tbody>{data.assignments.map((g) => (
            <tr key={g.id}><td><Link className="font-medium hover:underline" to={`/admin/identities/${g.identityId}`}>{g.identityName}</Link></td>
              <td>{g.entitlementName}</td><td><SourceLabel source={g.source} /></td><td>{ago(g.lastUsedAt)}</td></tr>
          ))}</tbody>
        </table></div>
      </Section>
      <RegisterClient open={registering} appId={app.id} onClose={() => setRegistering(false)} onDone={(s) => { setSecret(s); reload(); }} />
      <SamlSetup open={samlOpen} appId={app.id} current={data.saml} endpoints={data.endpoints} onClose={() => setSamlOpen(false)} onDone={reload} />
      <AddEntitlement open={addingEnt} appId={app.id} onClose={() => setAddingEnt(false)} onDone={reload} />
    </>
  );
}

function Row({ k, children }: { k: string; children: React.ReactNode }) {
  return <div className="grid gap-1 sm:grid-cols-[8.5rem_1fr] sm:gap-3"><dt className="text-ink-soft">{k}</dt><dd className="min-w-0">{children}</dd></div>;
}

function Provisioning({ app, admin, onDone }: { app: Application; admin: boolean; onDone: () => void }) {
  const [url, setUrl] = useState(app.scimBaseUrl ?? "");
  const [token, setToken] = useState("");
  const [enabled, setEnabled] = useState(app.provisioning);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  async function save(e: React.FormEvent) {
    e.preventDefault();
    setError(null); setSaved(false);
    try { await put(`/api/admin/applications/${app.id}/provisioning`, { scimBaseUrl: url || null, scimToken: token || null, enabled }); setToken(""); setSaved(true); onDone(); }
    catch (err) { setError(err instanceof ApiError ? err.problem.detail : "Couldn't save."); }
  }
  return (
    <Section title="Provisioning (SCIM 2.0)" aside={app.provisioning ? <Tag tone="ok">On</Tag> : <Tag tone="muted">Off</Tag>}>
      <form onSubmit={save} className="grid gap-3.5 px-4 py-4">
        <p className="text-sm text-ink-soft">Janus creates accounts in {app.name} when someone gets access, updates them when they move, and deactivates them when access ends.</p>
        <label className="field">SCIM base URL<input type="url" placeholder="https://app.example.com/scim/v2" value={url} onChange={(e) => setUrl(e.target.value)} disabled={!admin} /></label>
        <label className="field">Bearer token<input type="password" placeholder={app.hasScimToken ? "Saved. Enter a new one to replace it." : ""} value={token} onChange={(e) => setToken(e.target.value)} disabled={!admin} />
          <span className="hint">Stored encrypted.</span></label>
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} disabled={!admin} /> Provision accounts to {app.name}</label>
        {admin && <button className="btn btn-quiet justify-self-start">Save</button>}
        {saved && <Notice tone="ok">Saved.{enabled && " Everyone with access will be synced in the next few seconds."}</Notice>}
        <ErrorNote message={error} />
      </form>
    </Section>
  );
}

function RegisterClient({ open, appId, onClose, onDone }: { open: boolean; appId: string; onClose: () => void; onDone: (secret: string | null) => void }) {
  const [type, setType] = useState("confidential");
  const [uris, setUris] = useState("");
  const [error, setError] = useState<string | null>(null);
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    try {
      const r = await post<{ clientSecret: string | null }>(`/api/admin/applications/${appId}/client`, {
        confidential: type === "confidential", redirectUris: uris.split(/\s+/).filter(Boolean),
      });
      onClose(); onDone(r.clientSecret);
    } catch (err) { setError(err instanceof ApiError ? err.problem.detail : "Couldn't register."); }
  }
  return (
    <Modal open={open} title="Set up single sign-on" onClose={onClose}>
      <form onSubmit={submit} className="grid gap-3.5">
        <label className="field">App type<select value={type} onChange={(e) => setType(e.target.value)}>
          <option value="confidential">Web app with a server (gets a client secret)</option><option value="public">Single-page or mobile app (no secret)</option></select></label>
        <label className="field">Redirect URIs<textarea rows={3} required placeholder="https://app.example.com/callback" value={uris} onChange={(e) => setUris(e.target.value)} />
          <span className="hint">One per line. Exact match only; http is allowed only for localhost.</span></label>
        <p className="text-sm text-ink-soft">Every client uses the authorization code flow with PKCE. Tokens carry a <code className="mono">roles</code> claim with this person's access levels in this app.</p>
        <ErrorNote message={error} />
        <div className="flex justify-end gap-2"><button type="button" className="btn btn-quiet" onClick={onClose}>Cancel</button><button className="btn btn-primary">Register</button></div>
      </form>
    </Modal>
  );
}

function EditRedirects({ appId, client, onClose, onDone }: { appId: string; client: Client; onClose: () => void; onDone: () => void }) {
  const [uris, setUris] = useState(client.redirectUris.join("\n"));
  const [error, setError] = useState<string | null>(null);
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    try {
      await put(`/api/admin/applications/${appId}/client`, {
        confidential: client.type === "confidential", redirectUris: uris.split(/\s+/).filter(Boolean), postLogoutRedirectUris: client.postLogoutRedirectUris,
      });
      onClose(); onDone();
    } catch (err) { setError(err instanceof ApiError ? err.problem.detail : "Couldn't save."); }
  }
  return (
    <Modal open title="Edit redirect URIs" onClose={onClose}>
      <form onSubmit={submit} className="grid gap-3.5">
        <label className="field">Redirect URIs<textarea rows={4} required value={uris} onChange={(e) => setUris(e.target.value)} />
          <span className="hint">One per line. Exact match only; http is allowed only for localhost.</span></label>
        <ErrorNote message={error} />
        <div className="flex justify-end gap-2"><button type="button" className="btn btn-quiet" onClick={onClose}>Cancel</button><button className="btn btn-primary">Save</button></div>
      </form>
    </Modal>
  );
}

function AddEntitlement({ open, appId, onClose, onDone }: { open: boolean; appId: string; onClose: () => void; onDone: () => void }) {
  const [f, setF] = useState({ value: "", name: "", description: "", risk: "LOW", approval: "MANAGER", requestable: true, maxDays: "" });
  const [error, setError] = useState<string | null>(null);
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    try { await post(`/api/admin/applications/${appId}/entitlements`, { ...f, maxDays: f.maxDays ? Number(f.maxDays) : null }); onClose(); onDone(); }
    catch (err) { setError(err instanceof ApiError ? err.problem.detail : "Couldn't add it."); }
  }
  return (
    <Modal open={open} title="Add an access level" onClose={onClose}>
      <form onSubmit={submit} className="grid gap-3.5">
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="field">Name<input required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></label>
          <label className="field">Value in tokens<input required className="mono" pattern="[a-z0-9][a-z0-9._:\-]*" value={f.value} onChange={(e) => setF({ ...f, value: e.target.value })} /></label>
          <label className="field">Risk<select value={f.risk} onChange={(e) => setF({ ...f, risk: e.target.value })}><option>LOW</option><option>MEDIUM</option><option>HIGH</option></select></label>
          <label className="field">Approval<select value={f.approval} onChange={(e) => setF({ ...f, approval: e.target.value })}>
            <option value="NONE">None</option><option value="MANAGER">Manager</option><option value="MANAGER_AND_OWNER">Manager, then owner</option></select></label>
          <label className="field">Longest grant (days)<input type="number" min={1} max={365} value={f.maxDays} onChange={(e) => setF({ ...f, maxDays: e.target.value })} /><span className="hint">Empty for no limit</span></label>
        </div>
        <label className="field">Description<input value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></label>
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={f.requestable} onChange={(e) => setF({ ...f, requestable: e.target.checked })} /> People can request it</label>
        <ErrorNote message={error} />
        <div className="flex justify-end gap-2"><button type="button" className="btn btn-quiet" onClick={onClose}>Cancel</button><button className="btn btn-primary">Add</button></div>
      </form>
    </Modal>
  );
}

function SamlSetup({ open, appId, current, endpoints, onClose, onDone }: {
  open: boolean; appId: string; current: SamlSp | null; endpoints: Record<string, string>; onClose: () => void; onDone: () => void;
}) {
  const [mode, setMode] = useState<"metadata" | "manual">(current ? "manual" : "metadata");
  const [metadataXml, setMetadataXml] = useState("");
  const [entityId, setEntityId] = useState(current?.entityId ?? "");
  const [acsUrl, setAcsUrl] = useState(current?.acsUrl ?? "");
  const [nameIdFormat, setNameIdFormat] = useState(current?.nameIdFormat ?? "EMAIL");
  const [error, setError] = useState<string | null>(null);
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await put(`/api/admin/applications/${appId}/saml`, mode === "metadata" ? { metadataXml, nameIdFormat } : { entityId, acsUrl, nameIdFormat });
      onDone();
      onClose();
    } catch (err) {
      setError(err instanceof ApiError ? err.problem.detail : "Couldn't save.");
    }
  }
  return (
    <Modal open={open} title="SAML single sign-on" onClose={onClose} wide>
      <form onSubmit={submit} className="grid gap-4">
        <div className="rounded bg-rule-soft px-3 py-3 text-sm">
          <p className="font-semibold">1. Give the app Janus's details</p>
          <p className="mt-1 text-ink-soft">Most apps take the metadata URL. Otherwise: SSO URL <code className="mono">{endpoints.samlSso}</code>,
            entity ID <code className="mono">{endpoints.samlMetadata}</code>, and the signing certificate from Settings.</p>
          <div className="mt-2"><Copyable value={endpoints.samlMetadata} label="metadata URL" /></div>
        </div>
        <p className="text-sm font-semibold">2. Tell Janus about the app</p>
        <div className="flex gap-4 text-sm" role="radiogroup">
          <label className="flex items-center gap-2"><input type="radio" checked={mode === "metadata"} onChange={() => setMode("metadata")} /> Paste its metadata</label>
          <label className="flex items-center gap-2"><input type="radio" checked={mode === "manual"} onChange={() => setMode("manual")} /> Enter the values</label>
        </div>
        {mode === "metadata" ? (
          <label className="field">Service provider metadata (XML)
            <textarea rows={6} className="mono" value={metadataXml} onChange={(e) => setMetadataXml(e.target.value)} required
                      placeholder={'<md:EntityDescriptor entityID="https://app.example.com/saml" ...>'} />
          </label>
        ) : (
          <>
            <label className="field">Entity ID (audience)<input value={entityId} onChange={(e) => setEntityId(e.target.value)} required placeholder="https://app.example.com/saml/metadata" /></label>
            <label className="field">Assertion consumer service URL<input value={acsUrl} onChange={(e) => setAcsUrl(e.target.value)} required placeholder="https://app.example.com/saml/acs" />
              <span className="hint">Janus only ever sends assertions here, whatever a request asks for.</span></label>
          </>
        )}
        <label className="field">Identify people by
          <select value={nameIdFormat} onChange={(e) => setNameIdFormat(e.target.value as "EMAIL" | "PERSISTENT")}>
            <option value="EMAIL">Email address</option>
            <option value="PERSISTENT">Persistent id (survives an email change)</option>
          </select>
        </label>
        <ErrorNote message={error} />
        <div className="flex justify-end gap-2"><button type="button" className="btn btn-quiet" onClick={onClose}>Cancel</button><button className="btn btn-primary">Save</button></div>
      </form>
    </Modal>
  );
}
