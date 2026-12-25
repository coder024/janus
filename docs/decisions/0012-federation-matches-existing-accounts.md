# 0012. Upstream sign-in matches existing accounts; it never creates them

## Decision
"Sign in with Microsoft" or "with Google" makes Janus an OpenID Connect client of that provider
(authorization code with PKCE, state and nonce, ID token signature, issuer, audience and expiry checked).
The result only identifies a person who must already exist in Janus and be active.

Which claim identifies them matters:
- Microsoft Entra ID: `preferred_username`, from one named tenant. Never `email`, which tenant users can
  set themselves, and never the multi-tenant `common` endpoint.
- Google and other providers: `email`, only when `email_verified` is true, optionally limited to listed domains.

The provider's MFA (`amr` contains `mfa`) counts here only when an administrator trusts that provider.

## Consequences
- Joiners still come from HR or SCIM, so birthright access, reviews and offboarding cover everyone.
- Offboarding in Janus stops sign-in even if the upstream account is still active.
- Someone with an account at the provider but not here gets a clear "no account" message, and the
  attempt is logged.
