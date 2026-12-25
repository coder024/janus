-- Email delivery log (metadata only: links in emails are secrets and are never stored).
CREATE TABLE email_log (
    id          BIGSERIAL PRIMARY KEY,
    to_address  VARCHAR(254) NOT NULL,
    template    VARCHAR(40)  NOT NULL,
    subject     VARCHAR(200) NOT NULL,
    status      VARCHAR(10)  NOT NULL CHECK (status IN ('SENT', 'FAILED', 'SKIPPED')),
    error       VARCHAR(500),
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now()
);
CREATE INDEX ix_email_log_at ON email_log (created_at DESC);

-- Upstream identity providers people can sign in with (Microsoft Entra ID, Google, any OpenID Connect provider).
CREATE TABLE identity_providers (
    id             UUID PRIMARY KEY,
    name           VARCHAR(100) NOT NULL,
    kind           VARCHAR(20)  NOT NULL CHECK (kind IN ('MICROSOFT', 'GOOGLE', 'OIDC')),
    issuer         VARCHAR(500) NOT NULL,
    client_id      VARCHAR(200) NOT NULL,
    client_secret  TEXT NOT NULL,                       -- AES-GCM encrypted
    domains        TEXT[] NOT NULL DEFAULT '{}',        -- email domains allowed to sign in this way; empty = any
    trust_mfa      BOOLEAN NOT NULL DEFAULT false,      -- accept the provider's MFA claim (amr contains "mfa") as MFA here
    enabled        BOOLEAN NOT NULL DEFAULT true,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Passkeys (WebAuthn credentials).
CREATE TABLE webauthn_credentials (
    credential_id   VARCHAR(512) PRIMARY KEY,           -- base64url
    identity_id     UUID NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    credential_data BYTEA NOT NULL,                     -- attested credential data: AAGUID, id, COSE public key
    sign_count      BIGINT NOT NULL DEFAULT 0,
    name            VARCHAR(100) NOT NULL,
    transports      VARCHAR(200),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at    TIMESTAMPTZ
);
CREATE INDEX ix_webauthn_identity ON webauthn_credentials (identity_id);

-- SAML 2.0 service providers: applications that sign in with SAML instead of OpenID Connect.
CREATE TABLE saml_service_providers (
    app_id          UUID PRIMARY KEY REFERENCES applications(id) ON DELETE CASCADE,
    entity_id       VARCHAR(500) NOT NULL UNIQUE,
    acs_url         VARCHAR(500) NOT NULL,
    name_id_format  VARCHAR(20)  NOT NULL DEFAULT 'EMAIL' CHECK (name_id_format IN ('EMAIL', 'PERSISTENT')),
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT now()
);

-- The identity provider's SAML signing key and certificate.
CREATE TABLE saml_keys (
    id           VARCHAR(64) PRIMARY KEY,
    private_key  TEXT NOT NULL,                         -- PKCS#8, AES-GCM encrypted
    certificate  TEXT NOT NULL,                         -- X.509, base64 DER
    status       VARCHAR(10) NOT NULL CHECK (status IN ('ACTIVE', 'RETIRED')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX uq_one_active_saml_key ON saml_keys (status) WHERE status = 'ACTIVE';

-- Sign-ins to SAML apps have no OAuth client id, so the log records the application directly too.
ALTER TABLE sign_in_events ADD COLUMN app_id UUID;
ALTER TABLE sign_in_events ADD COLUMN method VARCHAR(20);   -- PASSWORD, PASSKEY, FEDERATED, SSO
