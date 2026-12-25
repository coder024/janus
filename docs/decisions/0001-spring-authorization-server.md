# 0001. Build the OpenID Connect provider on Spring Authorization Server

## Context
An identity provider's protocol layer (authorization codes, PKCE, token formats, discovery, JWKS,
client authentication, refresh rotation) is where subtle mistakes become account takeovers. It is also
well specified and already implemented by a maintained, widely reviewed library.

## Decision
Use Spring Authorization Server (part of Spring Security 7) for the protocol: `/oauth2/authorize`,
`/oauth2/token`, `/oauth2/jwks`, `/userinfo`, introspection, revocation and discovery. Janus adds
what a workforce identity product needs around it: the login experience, MFA, Conditional Access,
per-app assignment, the claims each app receives, database-backed clients and signing keys.

## Consequences
- Protocol behaviour follows the specs and gets security fixes upstream.
- Integration points are explicit: a filter before the authorization endpoint (assignment and policy),
  a token customizer (claims), a `JWKSource`/`JwtEncoder` pair (key rotation).
- Spring Security 7 records authentication factors (`FactorGrantedAuthority`) with the time each was
  proven; Janus sets them so `auth_time` and `amr` are correct.
- Refresh tokens are not issued to public clients (browser apps); they get short sessions instead.
