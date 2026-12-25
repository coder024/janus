# 0018. Revoke access in connected apps with OpenID Shared Signals

**Status:** accepted

## Context
When Janus signs someone out or disables them, apps that already let them in keep their own sessions until
those expire. Rampart's sessions last up to 8 hours, and a checked-out root password stays visible for the
whole checkout. Zero Trust means a decision made in the identity provider should reach every app within seconds.

## Decision
- Janus is an **OpenID Shared Signals Framework transmitter**. It pushes a Security Event Token (RFC 8417) to
  each registered receiver over HTTP (RFC 8935) when:
  - sessions end (CAEP `session-revoked`),
  - an account is disabled or enabled (RISC `account-disabled`, `account-enabled`),
  - a person's risk changes because of an incident (CAEP `risk-level-change`).
- Tokens identify the person with `sub_id` in the email format, are signed with Janus's **current OIDC signing
  key** (`typ: secevent+jwt`), and carry the receiver's audience. Receivers verify them with the JWKS they already
  use for ID tokens: no new secret to share.
- Signals are queued in the same transaction as the change and retried with backoff (up to 30 attempts).
- **Rampart** is the reference receiver: it checks the signature, issuer, audience, age and `typ`, ignores
  replays by `jti`, and then ends the person's sessions, cancels their requests, takes back what they hold
  (rotating any password they saw), and refuses checkouts and reveals while the risk is high.
- The other way round, Rampart sends its audit trail to Janus as a **workload** with the
  `janus-soc:events.write` scope, so the connection is owned, least-privilege and stoppable with the kill switch.

## Consequences
- Receivers are registered by an administrator; the SSF stream-management API (receivers registering
  themselves, polling delivery) is on the roadmap.
- A receiver that is down misses nothing within the retry window; after it, the signal is dropped and logged,
  and the receiver's own session limits still apply.
- People are matched by email, so a receiver must use the same email as Janus.
