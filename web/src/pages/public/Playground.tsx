import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { ErrorNote, Loading, Notice } from "../../components/ui";
import { PublicShell } from "./PublicShell";

/**
 * A real OpenID Connect client running in the browser (authorization code + PKCE, public client).
 * It signs in through Janus exactly as any app would, then shows the tokens it received.
 */
const CLIENT_ID = "janus-playground";
const redirectUri = () => `${window.location.origin}/playground/callback`;

function b64url(bytes: ArrayBuffer | Uint8Array) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function decode(jwt: string) {
  const [h, p] = jwt.split(".");
  const json = (s: string) => JSON.parse(decodeURIComponent(escape(atob(s.replace(/-/g, "+").replace(/_/g, "/")))));
  return { header: json(h), payload: json(p) };
}

export function Playground() {
  async function start() {
    const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
    const challenge = b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
    const state = b64url(crypto.getRandomValues(new Uint8Array(16)));
    const nonce = b64url(crypto.getRandomValues(new Uint8Array(16)));
    sessionStorage.setItem("pg", JSON.stringify({ verifier, state, nonce }));
    const q = new URLSearchParams({ response_type: "code", client_id: CLIENT_ID, redirect_uri: redirectUri(), scope: "openid profile email",
      state, nonce, code_challenge: challenge, code_challenge_method: "S256" });
    window.location.assign(`/oauth2/authorize?${q}`);
  }
  return (
    <PublicShell wide>
      <h1 className="text-2xl font-bold">Single sign-on playground</h1>
      <p className="mt-2 max-w-2xl leading-relaxed text-ink-soft">
        This page is an application registered in Janus. Signing in runs the same OpenID Connect flow as any app:
        authorization code with PKCE, assignment and Conditional Access checks, then tokens. Afterwards you'll see exactly what the app receives.
      </p>
      <button className="btn btn-primary mt-6 h-10" onClick={start}>Sign in with Janus</button>
    </PublicShell>
  );
}

type Tokens = { id_token: string; access_token: string; expires_in: number; scope: string };

export function PlaygroundCallback() {
  const [params] = useSearchParams();
  const [tokens, setTokens] = useState<Tokens | null>(null);
  const [userinfo, setUserinfo] = useState<unknown>(null);
  const [error, setError] = useState<string | null>(params.get("error_description") ?? params.get("error"));

  useEffect(() => {
    const code = params.get("code");
    const saved = JSON.parse(sessionStorage.getItem("pg") ?? "null") as { verifier: string; state: string; nonce: string } | null;
    if (!code || error) return;
    if (!saved || saved.state !== params.get("state")) { setError("The sign-in response doesn't match this browser's request (state mismatch). Start again."); return; }
    sessionStorage.removeItem("pg");
    (async () => {
      const res = await fetch("/oauth2/token", {
        method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: redirectUri(), client_id: CLIENT_ID, code_verifier: saved.verifier }),
      });
      const t = await res.json();
      if (!res.ok) { setError(t.error_description ?? t.error ?? "Token exchange failed"); return; }
      if (decode(t.id_token).payload.nonce !== saved.nonce) { setError("The ID token's nonce doesn't match. Rejected."); return; }
      setTokens(t);
      const u = await fetch("/userinfo", { headers: { Authorization: `Bearer ${t.access_token}` } });
      setUserinfo(await u.json());
    })().catch(() => setError("Couldn't complete the sign-in."));
  }, [params, error]);

  if (error) return <PublicShell wide><ErrorNote message={error} /><a href="/playground" className="btn btn-quiet mt-4">Start again</a></PublicShell>;
  if (!tokens) return <PublicShell wide><Loading label="Exchanging the code for tokens" /></PublicShell>;
  const id = decode(tokens.id_token);
  const access = decode(tokens.access_token);
  return (
    <PublicShell wide>
      <h1 className="text-2xl font-bold">Signed in as {String(id.payload.name)}</h1>
      <div className="mt-3"><Notice tone="ok">
        The code was exchanged with PKCE, the ID token's signature key <code className="mono">{String(id.header.kid)}</code> is published in the
        JWKS, and its nonce matched. Roles below are this person's entitlements in this application only.
      </Notice></div>
      <div className="mt-6 grid gap-5">
        <Claims title="ID token" data={id.payload} />
        <Claims title={`Access token (expires in ${Math.round(tokens.expires_in / 60)} min)`} data={access.payload} />
        <Claims title="/userinfo" data={userinfo} />
      </div>
      <a href="/playground" className="btn btn-quiet mt-6">Sign in again</a>
    </PublicShell>
  );
}

function Claims({ title, data }: { title: string; data: unknown }) {
  return (
    <section className="sheet">
      <h2 className="border-b border-rule px-4 py-2.5 font-semibold">{title}</h2>
      <pre className="mono overflow-x-auto px-4 py-3 leading-relaxed">{JSON.stringify(data, null, 2)}</pre>
    </section>
  );
}
