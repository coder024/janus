# 0004. Ending access quickly: session versions, deleted authorizations, short access tokens

## Context
When someone leaves, is suspended or loses access, the change must take effect in minutes, not when
their session happens to expire.

## Decision
- Each identity has a `session_version`. Every request from a browser compares the session's copy with
  the database; ending sessions increments it, so every browser is signed out at its next request.
- Revoking access deletes the person's stored OAuth authorizations for that app, so refresh tokens and
  introspection fail immediately. Leaving deletes them for every app.
- Access tokens are JWTs valid for 5 minutes (configurable). Apps that verify locally may accept one
  for at most that long; apps that need instant revocation use introspection.
- Refresh tokens rotate on every use; the old one stops working.

## Consequences
- One indexed query per browser request.
- Offboarding is effective everywhere within the access-token lifetime, and immediately for refreshes,
  introspection and Janus itself. `OidcFlowIT` checks each of these.
