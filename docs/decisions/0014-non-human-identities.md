# 0014. Non-human identities are owned, scoped and temporary

## Context
Companies now run AI agents in production with access to real tools: refunds, code, payroll. Their
credentials usually live in a config file, belong to nobody, hold more than they use and never expire.
When the person who set one up leaves, it keeps running.

## Decision
A workload (AI agent, service account, integration) is a first-class identity in Janus, next to people:

- **Owned.** It must have an active person as owner; a backup owner is optional. When the owner leaves,
  the backup owner takes over, else the owner's manager. With neither, the workload is suspended: nobody
  would answer for what it does.
- **Scoped.** Applications publish API scopes with a risk level. A workload gets only scopes granted to it,
  each with a reason. High-risk scopes always end, within 90 days. The OAuth client's allowed scopes are
  kept in step with the grants, and the token endpoint checks again, so an expired grant can't be used.
- **Temporary.** Agents end after 90 days and services after a year unless the owner confirms they're still
  needed. Agent tokens last 5 minutes.
- **Observable.** Every token asked for is recorded (issued or refused, scopes, the person acted for, IP),
  and scope use feeds least-privilege findings.

## Consequences
- Access reviews for machines are cheap: the owner answers one question ("still needed?") and the findings
  show which scopes to remove.
- Suspending a workload deletes its stored authorizations, so introspection fails at once; self-contained
  JWTs it already holds stay valid until they expire, which is why agent tokens are short.
- Client secrets are still shared secrets. Workload identity federation (a platform's own OIDC token in
  place of a secret) is on the roadmap.
