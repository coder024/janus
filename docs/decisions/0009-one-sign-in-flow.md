# 0009. One sign-in flow for every way in

## Decision
Password, passkey and upstream (Microsoft, Google) sign-ins each prove who someone is, then hand over to
the same `SignInFlow`: account active, assigned to the target app, Conditional Access, MFA if required,
then the session. The session records which factors were used (`PASSWORD`, `TOTP`, `WEBAUTHN`,
`FEDERATED`, `UPSTREAM_MFA`), with the time of each. OIDC tokens carry them as `amr`; SAML assertions as
the authentication context.

OIDC and SAML single sign-on from an existing session go through the same per-app checks (ADR 0003).

## Consequences
- A new sign-in method only has to answer "who is this?". It can't skip a policy by accident.
- Step-up works the same everywhere: a password session that meets an MFA policy is asked for a passkey
  or a code, then continues to the app it was going to, OIDC or SAML.
- The sign-in log shows the method of every sign-in, so a policy can be reviewed against how people
  actually sign in.
