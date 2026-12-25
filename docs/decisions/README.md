# Decision records

Short notes on choices that shape Janus. Read the one for the area you're changing; add one when you
make a decision of the same weight.

| # | Decision |
|---|---|
| [0001](0001-spring-authorization-server.md) | Build the OpenID Connect provider on Spring Authorization Server |
| [0002](0002-plain-sql.md) | Plain SQL with JdbcClient instead of JPA |
| [0003](0003-decide-access-per-app.md) | Decide access on every sign-in to every app, not only at the password |
| [0004](0004-revocation.md) | Ending access quickly: session versions, deleted authorizations, short access tokens |
| [0005](0005-birthright-rules.md) | Birthright rules grant and remove only birthright access |
| [0006](0006-access-reviews.md) | Access reviews recommend from facts; people decide; silence means remove |
| [0007](0007-provisioning-queue.md) | Provisioning syncs current state from a database queue |
| [0008](0008-secrets-at-rest.md) | Encrypt the secrets Janus must read; hash the ones it only checks |
| [0009](0009-one-sign-in-flow.md) | One sign-in flow for every way in: password, passkey, Microsoft or Google |
| [0010](0010-saml-without-opensaml.md) | SAML with the JDK's XML signature, not OpenSAML |
| [0011](0011-passkeys.md) | Passkeys are a first factor and count as MFA |
| [0012](0012-federation-matches-existing-accounts.md) | Upstream sign-in matches existing accounts; it never creates them |
| [0013](0013-email-after-commit.md) | Send email after the transaction commits, and keep no bodies |
| [0014](0014-non-human-identities.md) | Non-human identities are owned, scoped and temporary |
| [0015](0015-agents-act-for-people-with-token-exchange.md) | Agents act for people with token exchange, and get the intersection |
| [0016](0016-identity-threat-detection.md) | Identity threat detection: rules in SQL, one incident per subject, risk fed back into sign-in |
| [0017](0017-siem-outbox-ocsf.md) | SIEM export from a transactional outbox, in OCSF |
| [0018](0018-shared-signals.md) | Revoke access in connected apps with OpenID Shared Signals |
