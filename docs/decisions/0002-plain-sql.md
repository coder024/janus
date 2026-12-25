# 0002. Plain SQL with JdbcClient instead of JPA

## Context
Most of Janus's queries are reports and conditional updates: "who holds both sides of this policy",
"active people who haven't signed in for 90 days", "claim the next provisioning jobs with SKIP LOCKED",
"move approvals waiting on a leaver to their manager". Access decisions must be easy to audit.

## Decision
Use Spring's `JdbcClient` with explicit SQL and records. Flyway owns the schema.

## Consequences
- Every query an auditor might ask about is readable in one place.
- No lazy loading or flush ordering surprises inside security-sensitive transactions.
- Mapping code is written by hand; tests against real Postgres catch mistakes (one did: an untyped
  `NULL` parameter in the leaver flow, found by `OidcFlowIT`).
