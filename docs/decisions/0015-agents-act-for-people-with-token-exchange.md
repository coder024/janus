# 0015. Agents act for people with token exchange, and get the intersection

## Context
An agent inside an application (Munim's support agent, say) works for whoever is using it. If it calls APIs
with its own broad credentials, any user can make it do things they aren't allowed to do themselves, and
the audit trail only shows "the agent".

## Decision
Agents marked "acts for the signed-in person" use OAuth 2.0 Token Exchange (RFC 8693, built into Spring
Authorization Server). The agent authenticates as itself and presents the person's access token. Janus
issues a token only when:

1. the person's token was issued by Janus to the agent's host application, and is still valid;
2. the person is still active;
3. every requested scope is granted to the agent **and** allowed for the person (they hold the scope's
   entitlement, or have access to the application when the scope names none).

The token's `sub` is the person and `act.sub` is the agent, so APIs can enforce and log both. Anything
else is refused with the reason, and the refusal is recorded.

We use the impersonation form of the grant (no separate actor token) and add `act` ourselves, because the
requesting client is the actor and is already authenticated. The checks above are made where the token is
built, so no path can skip them.

## Consequences
- An agent can't do more for someone than they could do themselves, whatever the agent holds.
- An agent that holds a high-risk scope *without* acting for people is flagged: nobody stands behind each use.
- APIs that want the full picture must read `act`; those that don't still get a correctly scoped token.
