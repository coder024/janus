# 0008. Encrypt the secrets Janus must read; hash the ones it only checks

## Decision
- Hashed: passwords (bcrypt), client secrets (bcrypt), SCIM bearer tokens and one-time links (SHA-256
  of 256-bit random values). Shown once when created.
- Encrypted with AES-256-GCM under `JANUS_ENCRYPTION_KEY`, each value with its own random nonce:
  TOTP secrets, token signing keys, the SAML signing key, downstream SCIM tokens, upstream identity
  provider client secrets.
- The audit trail is append-only: a database trigger rejects updates and deletes.

## Consequences
- A database copy alone can't sign tokens, generate MFA codes or call downstream apps.
- Losing the encryption key loses MFA enrolments and signing keys. Back it up separately from the database.
- `JANUS_ENV=production` refuses to start with a missing or weak key, a non-https issuer, insecure
  cookies, demo data or plain-http provisioning.
