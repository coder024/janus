-- Non-human identities: service accounts, integrations and AI agents.

-- Scopes an application's API offers (the "tools" an agent can be given), e.g. kosh:refunds.create.
CREATE TABLE api_scopes (
    id              UUID PRIMARY KEY,
    app_id          UUID NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    name            VARCHAR(120) NOT NULL UNIQUE,
    description     VARCHAR(300),
    risk            VARCHAR(6) NOT NULL DEFAULT 'LOW' CHECK (risk IN ('LOW', 'MEDIUM', 'HIGH')),
    -- When an agent acts for a person, the person must hold this entitlement too (else: any access to the app).
    entitlement_id  UUID REFERENCES entitlements(id) ON DELETE SET NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE workloads (
    id                  UUID PRIMARY KEY,
    name                VARCHAR(120) NOT NULL UNIQUE,
    kind                VARCHAR(12)  NOT NULL CHECK (kind IN ('AI_AGENT', 'SERVICE', 'INTEGRATION')),
    purpose             VARCHAR(500) NOT NULL,
    environment         VARCHAR(12)  NOT NULL DEFAULT 'PRODUCTION' CHECK (environment IN ('PRODUCTION', 'STAGING', 'DEVELOPMENT')),
    owner_id            UUID NOT NULL REFERENCES identities(id),
    backup_owner_id     UUID REFERENCES identities(id),
    status              VARCHAR(10)  NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'RETIRED')),
    status_reason       VARCHAR(300),
    client_id           VARCHAR(100) NOT NULL UNIQUE,
    secret_created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- AI agents only: may it act for a signed-in person (token exchange), and for which application's users.
    delegation          BOOLEAN NOT NULL DEFAULT false,
    host_app_id         UUID REFERENCES applications(id),
    model               VARCHAR(100),
    runtime             VARCHAR(100),
    token_minutes       INT NOT NULL DEFAULT 5 CHECK (token_minutes BETWEEN 1 AND 60),
    expires_at          TIMESTAMPTZ NOT NULL,
    attested_at         TIMESTAMPTZ NOT NULL DEFAULT now(),   -- owner last confirmed it's still needed
    last_used_at        TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (backup_owner_id IS NULL OR backup_owner_id <> owner_id),
    CHECK (NOT delegation OR kind = 'AI_AGENT')
);

CREATE TABLE workload_grants (
    workload_id    UUID NOT NULL REFERENCES workloads(id) ON DELETE CASCADE,
    scope_id       UUID NOT NULL REFERENCES api_scopes(id) ON DELETE CASCADE,
    justification  VARCHAR(500) NOT NULL,
    granted_by     VARCHAR(254) NOT NULL,
    granted_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at     TIMESTAMPTZ,
    last_used_at   TIMESTAMPTZ,
    uses           BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (workload_id, scope_id)
);

-- Every token a workload asked for: issued or refused, for itself or on behalf of a person.
CREATE TABLE workload_events (
    id             BIGSERIAL PRIMARY KEY,
    workload_id    UUID REFERENCES workloads(id) ON DELETE SET NULL,
    client_id      VARCHAR(100) NOT NULL,
    grant_type     VARCHAR(20) NOT NULL,            -- CLIENT_CREDENTIALS or TOKEN_EXCHANGE
    on_behalf_of   UUID REFERENCES identities(id),
    scopes         TEXT[] NOT NULL DEFAULT '{}',
    result         VARCHAR(10) NOT NULL CHECK (result IN ('ISSUED', 'DENIED')),
    reason         VARCHAR(300),
    ip             VARCHAR(64),
    at             TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_workload_events ON workload_events (workload_id, at DESC);
CREATE INDEX ix_workload_events_at ON workload_events (at DESC);
