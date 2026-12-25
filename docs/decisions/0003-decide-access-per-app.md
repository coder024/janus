# 0003. Decide access on every sign-in to every app, not only at the password

## Context
With single sign-on, someone types their password once and then opens many apps. If access were checked
only at the password step, a session started for a low-risk app would open a high-risk one, and access
removed during the day would keep working until the session ended.

## Decision
Before every `/oauth2/authorize` from a signed-in browser, Janus checks:
1. the person is still active and assigned to that application (holds one of its entitlements);
2. Conditional Access for that app, the request's IP and current risk.
`BLOCK` stops the sign-in; `REQUIRE_MFA` without MFA in this session asks for a code (step-up) and
then continues. Every outcome is written to the sign-in log with each policy's result.

## Consequences
- MFA can be required for high-sensitivity apps only, without bothering people elsewhere.
- Policies can be trialled in report-only mode: evaluated and logged on real traffic, never enforced.
- A policy that would block every sign-in with no exclusions is refused when saved.
