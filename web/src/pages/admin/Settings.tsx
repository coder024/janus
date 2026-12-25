import { useState } from "react";
import { useSearchParams } from "react-router";
import { ApiError, del, get, post, type Page } from "../../lib/api";
import { useLoad } from "../../lib/useLoad";
import { ago, dateTime } from "../../lib/format";
import { useSession } from "../../lib/session";
import { EmailLog, IdentityProviders, SamlCertificate } from "./SignInSettings";
import { Copyable, Empty, ErrorNote, Loading, Notice, PageHeader, Section, Tag } from "../../components/ui";

type Key = { kid: string; status: "ACTIVE" | "PREVIOUS" | "RETIRED"; createdAt: string; retiredAt: string | null };
type ScimToken = { id: string; name: string; prefix: string; createdAt: string; lastUsedAt: string | null; revokedAt: string | null };
type Job = { id: number; appName: string; identityName: string; operation: string; status: string; attempts: number; lastError: string | null; createdAt: string; finishedAt: string | null };
type Group = { id: string; name: string; description: string | null; source: string; members: number };

const tabs = [["groups", "Groups"], ["sign-in", "Sign-in methods"], ["email", "Email"], ["provisioning", "Provisioning"], ["scim", "Inbound SCIM"], ["keys", "Signing keys"]] as const;

export function Settings() {
  const [params, setParams] = useSearchParams();
  const tab = params.get("tab") ?? "groups";
  const { me } = useSession();
  const admin = me?.consoleRole === "ADMIN";
  return (
    <>
      <PageHeader title="Settings" intro="Groups used by policies, how people sign in, email, the provisioning queue, tokens for systems that provision into Janus, and the keys that sign every token." />
      <div role="tablist" className="mb-5 flex flex-wrap gap-1 border-b border-rule">
        {tabs.map(([k, label]) => (
          <button key={k} role="tab" aria-selected={tab === k} onClick={() => setParams({ tab: k })}
                  className={`-mb-px border-b-2 px-3 py-2 text-sm font-semibold ${tab === k ? "border-verdigris" : "border-transparent text-ink-soft hover:text-ink"}`}>{label}</button>
        ))}
      </div>
      {tab === "groups" && <Groups admin={admin} />}
      {tab === "sign-in" && <div className="grid gap-6"><IdentityProviders admin={admin} /><SamlCertificate admin={admin} /></div>}
      {tab === "email" && <EmailLog admin={admin} />}
      {tab === "provisioning" && <Provisioning admin={admin} />}
      {tab === "scim" && <ScimTokens admin={admin} />}
      {tab === "keys" && <Keys admin={admin} />}
    </>
  );
}

function Groups({ admin }: { admin: boolean }) {
  const groups = useLoad(() => get<Group[]>("/api/admin/groups"));
  const [open, setOpen] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [error, setError] = useState<string | null>(null);
  async function add(e: React.FormEvent) {
    e.preventDefault();
    try { await post("/api/admin/groups", { name }); setName(""); groups.reload(); } catch (err) { setError(err instanceof ApiError ? err.problem.detail : "Couldn't add."); }
  }
  return (
    <Section title="Groups">
      {!groups.data ? <Loading /> : (
        <ul className="divide-y divide-rule-soft">{groups.data.map((g) => (
          <li key={g.id}>
            <button className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left hover:bg-[#f6f8f9]" onClick={() => setOpen(open === g.id ? null : g.id)} aria-expanded={open === g.id}>
              <span><span className="font-semibold">{g.name}</span>{g.source === "SCIM" && <> <Tag tone="info">From SCIM</Tag></>}<span className="block text-sm text-ink-soft">{g.description}</span></span>
              <span className="text-sm text-ink-soft">{g.members} {g.members === 1 ? "member" : "members"}</span>
            </button>
            {open === g.id && <Members groupId={g.id} admin={admin} onChange={groups.reload} />}
          </li>
        ))}</ul>
      )}
      {admin && (
        <form onSubmit={add} className="flex flex-wrap items-end gap-2 border-t border-rule px-4 py-3">
          <label className="field flex-1">New group<input required value={name} onChange={(e) => setName(e.target.value)} /></label><button className="btn btn-quiet">Add</button>
          <div className="w-full"><ErrorNote message={error} /></div>
        </form>
      )}
    </Section>
  );
}

function Members({ groupId, admin, onChange }: { groupId: string; admin: boolean; onChange: () => void }) {
  const members = useLoad(() => get<{ id: string; displayName: string; username: string }[]>(`/api/admin/groups/${groupId}/members`), [groupId]);
  const [q, setQ] = useState("");
  const found = useLoad(() => (q.length > 1 ? get<Page<{ id: string; displayName: string }>>(`/api/admin/identities?q=${encodeURIComponent(q)}&size=6&status=ACTIVE`) : Promise.resolve(null)), [q]);
  const change = () => { members.reload(); onChange(); };
  return (
    <div className="bg-[#f7f9fa] px-4 py-3">
      <ul className="flex flex-wrap gap-2">{members.data?.map((m) => (
        <li key={m.id} className="inline-flex items-center gap-2 rounded-full border border-rule bg-sheet px-3 py-1 text-sm">{m.displayName}
          {admin && <button className="text-bad" aria-label={`Remove ${m.displayName}`} onClick={async () => { await del(`/api/admin/groups/${groupId}/members/${m.id}`); change(); }}>×</button>}</li>))}</ul>
      {admin && (
        <div className="mt-3 max-w-sm">
          <input aria-label="Add a member" className="h-9 w-full rounded-md border border-rule px-2.5 text-sm" placeholder="Add someone: type a name" value={q} onChange={(e) => setQ(e.target.value)} />
          {found.data && <ul className="mt-1 rounded-md border border-rule bg-sheet">{found.data.items.map((p) => (
            <li key={p.id}><button className="w-full px-3 py-1.5 text-left text-sm hover:bg-rule-soft" onClick={async () => { await post(`/api/admin/groups/${groupId}/members`, { identityId: p.id }); setQ(""); change(); }}>{p.displayName}</button></li>))}</ul>}
        </div>
      )}
    </div>
  );
}

function Provisioning({ admin }: { admin: boolean }) {
  const [status, setStatus] = useState("");
  const { data, reload } = useLoad(() => get<Job[]>(`/api/admin/provisioning/jobs?status=${status}`), [status]);
  return (
    <Section title="Provisioning queue" aside={<div className="flex gap-2">
      <select aria-label="Status" className="h-8 rounded-md border border-rule px-2 text-sm" value={status} onChange={(e) => setStatus(e.target.value)}>
        <option value="">All</option><option value="PENDING">Pending</option><option value="FAILED">Failed</option><option value="DONE">Done</option></select>
      {admin && <button className="btn btn-quiet btn-sm" onClick={async () => { await post("/api/admin/provisioning/retry"); reload(); }}>Retry failed</button>}</div>}>
      <p className="px-4 pt-3 text-sm text-ink-soft">Changes waiting to be pushed to applications over SCIM. Network errors and rate limits are retried with backoff; other errors stop and are shown here.</p>
      {!data ? <Loading /> : data.length === 0 ? <Empty title="Nothing in the queue">Turn on provisioning for an application to start syncing accounts.</Empty> : (
        <div className="overflow-x-auto"><table className="table">
          <thead><tr><th>Queued</th><th>Application</th><th>Person</th><th>Change</th><th>Status</th><th>Attempts</th><th>Last error</th></tr></thead>
          <tbody>{data.map((j) => (
            <tr key={j.id}><td className="whitespace-nowrap">{dateTime(j.createdAt)}</td><td>{j.appName}</td><td>{j.identityName}</td><td>{j.operation === "UPSERT" ? "Create or update" : "Deactivate"}</td>
              <td>{j.status === "DONE" ? <Tag tone="ok">Done</Tag> : j.status === "FAILED" ? <Tag tone="bad">Failed</Tag> : <Tag tone="info">Pending</Tag>}</td>
              <td className="num">{j.attempts}</td><td className="max-w-xs text-xs text-bad">{j.lastError}</td></tr>))}</tbody>
        </table></div>
      )}
    </Section>
  );
}

function ScimTokens({ admin }: { admin: boolean }) {
  const { data, reload } = useLoad(() => get<{ tokens: ScimToken[]; baseUrl: string }>("/api/admin/scim-tokens"));
  const [name, setName] = useState("");
  const [created, setCreated] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  async function create(e: React.FormEvent) {
    e.preventDefault();
    try { setCreated((await post<{ token: string }>("/api/admin/scim-tokens", { name })).token); setName(""); reload(); }
    catch (err) { setError(err instanceof ApiError ? err.problem.detail : "Couldn't create it."); }
  }
  return (
    <Section title="Inbound SCIM">
      <div className="grid gap-3 px-4 py-4">
        <p className="text-sm text-ink-soft">Let Microsoft Entra ID, Okta or your HR system create and update people in Janus. In Entra, add a non-gallery enterprise application, choose automatic provisioning, and enter:</p>
        {data && <div className="grid gap-1 text-sm sm:grid-cols-[8rem_1fr]"><span className="text-ink-soft">Tenant URL</span><Copyable value={data.baseUrl} label="SCIM base URL" /></div>}
        {created && <><Notice tone="warn">This token is shown once. Paste it into the other system as the secret token now.</Notice><Copyable value={created} label="SCIM token" /></>}
        {admin && (
          <form onSubmit={create} className="flex flex-wrap items-end gap-2">
            <label className="field flex-1">Token name<input required placeholder="Microsoft Entra ID" value={name} onChange={(e) => setName(e.target.value)} /></label>
            <button className="btn btn-primary">Create token</button>
          </form>
        )}
        <ErrorNote message={error} />
      </div>
      {data && data.tokens.length > 0 && (
        <table className="table border-t border-rule"><thead><tr><th>Name</th><th>Token</th><th>Created</th><th>Last used</th><th /></tr></thead>
          <tbody>{data.tokens.map((t) => (
            <tr key={t.id}><td className="font-medium">{t.name}</td><td className="mono">{t.prefix}…</td><td>{dateTime(t.createdAt)}</td><td>{ago(t.lastUsedAt)}</td>
              <td className="r">{t.revokedAt ? <Tag tone="muted">Revoked</Tag> : admin && <button className="text-sm font-semibold text-bad" onClick={async () => { if (window.confirm(`Revoke "${t.name}"? Provisioning from that system stops.`)) { await del(`/api/admin/scim-tokens/${t.id}`); reload(); } }}>Revoke</button>}</td></tr>
          ))}</tbody></table>
      )}
    </Section>
  );
}

function Keys({ admin }: { admin: boolean }) {
  const { data, reload } = useLoad(() => get<Key[]>("/api/admin/signing-keys"));
  const active = data?.filter((k) => k.status !== "RETIRED") ?? [];
  return (
    <Section title="Token signing keys" aside={admin && <div className="flex gap-2">
      {data?.some((k) => k.status === "PREVIOUS") && <button className="btn btn-quiet btn-sm" onClick={async () => { if (window.confirm("Retire the previous key? Tokens it signed stop verifying.")) { await post("/api/admin/signing-keys/retire-previous"); reload(); } }}>Retire previous</button>}
      <button className="btn btn-primary btn-sm" onClick={async () => { if (window.confirm("Rotate the signing key? New tokens use the new key; the old one stays published until you retire it.")) { await post("/api/admin/signing-keys/rotate"); reload(); } }}>Rotate key</button></div>}>
      <p className="px-4 pt-3 text-sm text-ink-soft">RSA 2048 keys, stored encrypted. Apps fetch the public keys from the JWKS endpoint. After rotating, wait at least one token lifetime before retiring the previous key.</p>
      {!data ? <Loading /> : (
        <table className="table mt-2"><thead><tr><th>Key id</th><th>Status</th><th>Created</th><th>Retired</th></tr></thead>
          <tbody>{data.map((k) => (
            <tr key={k.kid}><td className="mono">{k.kid}</td>
              <td>{k.status === "ACTIVE" ? <Tag tone="ok">Signing</Tag> : k.status === "PREVIOUS" ? <Tag tone="info">Published</Tag> : <Tag tone="muted">Retired</Tag>}</td>
              <td>{dateTime(k.createdAt)}</td><td>{k.retiredAt ? dateTime(k.retiredAt) : "-"}</td></tr>))}</tbody></table>
      )}
      {active.length > 0 && <p className="px-4 pb-3 text-xs text-ink-faint">{active.length} {active.length === 1 ? "key" : "keys"} published in the JWKS.</p>}
    </Section>
  );
}
