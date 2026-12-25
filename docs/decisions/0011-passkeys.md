# 0011. Passkeys are a first factor and count as MFA

## Decision
Passkeys are discoverable WebAuthn credentials with user verification required, so "Sign in with a
passkey" needs no username. Because the device checked a fingerprint, face or PIN, a passkey satisfies
*require MFA* on its own, and it can also be the second step after a password.

Verification uses webauthn4j. Attestation isn't requested (`none`): we trust the user's device, not a
particular authenticator model. The relying-party ID is the host in `JANUS_ISSUER`. Challenges are
random, kept in the session, single-use and valid for 3 minutes. A signature counter that doesn't move
forward is treated as a cloned key and refused.

## Consequences
- Phishing-resistant sign-in for everyone who adds a passkey, with no extra server to run.
- Changing the issuer host means everyone adds their passkeys again.
- Passwords stay: an account can't yet be passkey-only.
