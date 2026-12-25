# 0010. SAML with the JDK's XML signature, not OpenSAML

## Context
Some applications only accept SAML. The usual Java choice is OpenSAML, which is large, published outside
Maven Central, and brings its own XML stack.

## Decision
Implement the identity-provider side of the Web Browser SSO profile directly: parse AuthnRequests with a
hardened `DocumentBuilder` (no DTDs, no external entities), build responses with the DOM, and sign with
`javax.xml.crypto.dsig` (enveloped, exclusive canonicalisation, RSA-SHA256). Both the response and the
assertion are signed. The signing key is a self-signed certificate made with BouncyCastle, separate
from the OIDC keys because SAML apps pin it.

Only what the profile needs is supported: HTTP-Redirect and HTTP-POST requests, HTTP-POST responses,
email or persistent NameID. Responses only go to the ACS URL registered for the app; a request can't ask
for another one.

## Consequences
- A few hundred lines we own, and a test that verifies signatures exactly as a service provider would. It
  caught a namespace that canonicalisation didn't see.
- Not supported yet: single logout, signed AuthnRequests, encrypted assertions. They're on the roadmap.
- A cross-site HTTP-POST arrives without the SameSite=Lax session cookie, so Janus checks it and
  re-sends it to itself as an HTTP-Redirect, which does carry the cookie.
