-- Janus schema.
-- Identity data (identities, groups), the application catalogue (applications, entitlements),
-- who has what (access_grants), how access is decided (birthright rules, Conditional Access,
-- separation of duties), governance (requests, certifications), and the logs auditors ask for.

-- ---------------------------------------------------------------- identities
CREATE TABLE identities (
    id               UUID PRIMARY KEY,
    username         VARCHAR(254) NOT NULL,             -- sign-in name, an email address
    display_name     VARCHAR(200) NOT NULL,
    given_name       VARCHAR(100),
    family_name      VARCHAR(100),
    employee_id      VARCHAR(64),                       -- key from the HR source
    department       VARCHAR(100),
    title            VARCHAR(150),
    location         VARCHAR(100),
    employee_type    VARCHAR(20)  NOT NULL DEFAULT 'EMPLOYEE' CHECK (employee_type IN ('EMPLOYEE', 'CONTRACTOR', 'SERVICE')),
    manager_id       UUID REFERENCES identities(id),
    status           VARCHAR(20)  NOT NULL DEFAULT 'STAGED' CHECK (status IN ('STAGED', 'ACTIVE', 'SUSPENDED', 'TERMINATED')),
    source           VARCHAR(20)  NOT NULL DEFAULT 'MANUAL' CHECK (source IN ('HR', 'SCIM', 'MANUAL')),
    external_id      VARCHAR(200),                      -- id in the system that created it (SCIM externalId)
    console_role     VARCHAR(20)  NOT NULL DEFAULT 'USER' CHECK (console_role IN ('USER', 'AUDITOR', 'ADMIN')),
    password_hash    VARCHAR(200),
    mfa_secret       TEXT,                              -- TOTP secret, AES-GCM encrypted
    mfa_enrolled_at  TIMESTAMPTZ,
    mfa_last_step    BIGINT,                            -- last accepted TOTP time step, blocks replay
    session_version  INT          NOT NULL DEFAULT 0,   -- bumped to end every session of this identity
    start_date       DATE,
    end_date         DATE,
    last_login_at    TIMESTAMPTZ,
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CHECK (manager_id IS NULL OR manager_id <> id)
);
CREATE UNIQUE INDEX uq_identity_username ON identities (lower(username));
CREATE UNIQUE INDEX uq_identity_employee_id ON identities (employee_id) WHERE employee_id IS NOT NULL;
CREATE INDEX ix_identity_manager ON identities (manager_id);

-- One-time links: account activation and password reset. Only the SHA-256 of the token is stored.
CREATE TABLE identity_tokens (
    token_hash   CHAR(64) PRIMARY KEY,
    identity_id  UUID NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    purpose      VARCHAR(20) NOT NULL CHECK (purpose IN ('ACTIVATION', 'PASSWORD_RESET')),
    expires_at   TIMESTAMPTZ NOT NULL,
    used_at      TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE groups (
    id           UUID PRIMARY KEY,
    name         VARCHAR(150) NOT NULL,
    description  VARCHAR(500),
    source       VARCHAR(20) NOT NULL DEFAULT 'MANUAL' CHECK (source IN ('MANUAL', 'SCIM', 'RULE')),
    external_id  VARCHAR(200),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX uq_group_name ON groups (lower(name));

CREATE TABLE group_members (
    group_id     UUID NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    identity_id  UUID NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    added_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (group_id, identity_id)
);
CREATE INDEX ix_group_members_identity ON group_members (identity_id);

-- ---------------------------------------------------------------- applications and access
CREATE TABLE applications (
    id                 UUID PRIMARY KEY,
    name               VARCHAR(150) NOT NULL,
    description        VARCHAR(500),
    owner_id           UUID REFERENCES identities(id),
    client_id          VARCHAR(100) UNIQUE,                -- the OIDC client in oauth2_registered_client
    launch_url         VARCHAR(500),
    sensitivity        VARCHAR(10) NOT NULL DEFAULT 'NORMAL' CHECK (sensitivity IN ('NORMAL', 'HIGH')),
    scim_base_url      VARCHAR(500),                       -- downstream SCIM 2.0 endpoint, if provisioned
    scim_token         TEXT,                               -- AES-GCM encrypted bearer token
    provisioning       BOOLEAN NOT NULL DEFAULT false,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX uq_application_name ON applications (lower(name));

CREATE TABLE entitlements (
    id            UUID PRIMARY KEY,
    app_id        UUID NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    value         VARCHAR(100) NOT NULL,          -- what the app receives in the "roles" claim
    name          VARCHAR(150) NOT NULL,
    description   VARCHAR(500),
    risk          VARCHAR(10)  NOT NULL DEFAULT 'LOW' CHECK (risk IN ('LOW', 'MEDIUM', 'HIGH')),
    requestable   BOOLEAN NOT NULL DEFAULT true,
    approval      VARCHAR(20)  NOT NULL DEFAULT 'MANAGER' CHECK (approval IN ('NONE', 'MANAGER', 'MANAGER_AND_OWNER')),
    max_days      INT CHECK (max_days IS NULL OR max_days > 0),   -- longest a request may grant
    UNIQUE (app_id, value)
);

-- Who has which entitlement, why, and since when. Revoked grants stay for the record.
CREATE TABLE access_grants (
    id              UUID PRIMARY KEY,
    identity_id     UUID NOT NULL REFERENCES identities(id),
    entitlement_id  UUID NOT NULL REFERENCES entitlements(id),
    source          VARCHAR(20) NOT NULL CHECK (source IN ('BIRTHRIGHT', 'REQUEST', 'MANUAL', 'SCIM')),
    rule_id         UUID,                          -- the birthright rule that granted it
    request_id      UUID,                          -- the request that granted it
    granted_by      UUID REFERENCES identities(id),
    granted_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at      TIMESTAMPTZ,
    last_used_at    TIMESTAMPTZ,                   -- last token issued carrying this entitlement
    revoked_at      TIMESTAMPTZ,
    revoked_by      UUID REFERENCES identities(id),
    revoked_reason  VARCHAR(300)
);
CREATE UNIQUE INDEX uq_active_grant ON access_grants (identity_id, entitlement_id) WHERE revoked_at IS NULL;
CREATE INDEX ix_grants_entitlement ON access_grants (entitlement_id) WHERE revoked_at IS NULL;

-- Birthright access: attribute conditions -> entitlements (RBAC by department/title, ABAC by any attribute).
CREATE TABLE birthright_rules (
    id           UUID PRIMARY KEY,
    name         VARCHAR(150) NOT NULL,
    description  VARCHAR(500),
    conditions   JSONB NOT NULL,     -- [{"attribute":"department","operator":"EQUALS","values":["Finance"]}, ...] all must hold
    enabled      BOOLEAN NOT NULL DEFAULT true,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE birthright_rule_entitlements (
    rule_id         UUID NOT NULL REFERENCES birthright_rules(id) ON DELETE CASCADE,
    entitlement_id  UUID NOT NULL REFERENCES entitlements(id) ON DELETE CASCADE,
    PRIMARY KEY (rule_id, entitlement_id)
);

-- Pairs of entitlements one person must not hold together.
CREATE TABLE sod_policies (
    id              UUID PRIMARY KEY,
    name            VARCHAR(150) NOT NULL,
    description     VARCHAR(500),
    entitlement_a   UUID NOT NULL REFERENCES entitlements(id) ON DELETE CASCADE,
    entitlement_b   UUID NOT NULL REFERENCES entitlements(id) ON DELETE CASCADE,
    enforcement     VARCHAR(10) NOT NULL DEFAULT 'BLOCK' CHECK (enforcement IN ('BLOCK', 'WARN')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (entitlement_a <> entitlement_b)
);

-- ---------------------------------------------------------------- Conditional Access
CREATE TABLE named_locations (
    id          UUID PRIMARY KEY,
    name        VARCHAR(100) NOT NULL,
    cidrs       TEXT[] NOT NULL,
    trusted     BOOLEAN NOT NULL DEFAULT true,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE ca_policies (
    id           UUID PRIMARY KEY,
    name         VARCHAR(150) NOT NULL,
    description  VARCHAR(500),
    state        VARCHAR(12) NOT NULL DEFAULT 'ON' CHECK (state IN ('ON', 'REPORT_ONLY', 'OFF')),
    conditions   JSONB NOT NULL,   -- {"users":"ALL"|..., "groups":[], "excludeGroups":[], "apps":"ALL"|[], "sensitivity":"HIGH", "locations":"ANY"|"UNTRUSTED", "risk":["MEDIUM","HIGH"], "consoleRoles":["ADMIN"]}
    grant_control VARCHAR(12) NOT NULL CHECK (grant_control IN ('BLOCK', 'REQUIRE_MFA')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------- governance
CREATE TABLE access_requests (
    id              UUID PRIMARY KEY,
    requester_id    UUID NOT NULL REFERENCES identities(id),
    beneficiary_id  UUID NOT NULL REFERENCES identities(id),
    entitlement_id  UUID NOT NULL REFERENCES entitlements(id),
    justification   VARCHAR(1000) NOT NULL,
    duration_days   INT CHECK (duration_days IS NULL OR duration_days > 0),
    status          VARCHAR(20) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED', 'DENIED', 'CANCELLED', 'FAILED')),
    sod_warning     VARCHAR(300),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at      TIMESTAMPTZ
);
CREATE UNIQUE INDEX uq_pending_request ON access_requests (beneficiary_id, entitlement_id) WHERE status = 'PENDING';

CREATE TABLE request_approvals (
    request_id   UUID NOT NULL REFERENCES access_requests(id) ON DELETE CASCADE,
    step         INT  NOT NULL,
    kind         VARCHAR(20) NOT NULL CHECK (kind IN ('MANAGER', 'APP_OWNER')),
    approver_id  UUID NOT NULL REFERENCES identities(id),
    decision     VARCHAR(10) CHECK (decision IN ('APPROVED', 'DENIED')),
    comment      VARCHAR(500),
    decided_at   TIMESTAMPTZ,
    PRIMARY KEY (request_id, step)
);
CREATE INDEX ix_approvals_open ON request_approvals (approver_id) WHERE decision IS NULL;

CREATE TABLE certification_campaigns (
    id           UUID PRIMARY KEY,
    name         VARCHAR(150) NOT NULL,
    reviewer     VARCHAR(20) NOT NULL CHECK (reviewer IN ('MANAGER', 'APP_OWNER')),
    app_id       UUID REFERENCES applications(id),     -- null: every application
    status       VARCHAR(20) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'COMPLETED')),
    due_at       TIMESTAMPTZ NOT NULL,
    revoke_on_close BOOLEAN NOT NULL DEFAULT true,       -- undecided items are revoked when the campaign closes
    created_by   UUID REFERENCES identities(id),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ
);

CREATE TABLE review_items (
    id              UUID PRIMARY KEY,
    campaign_id     UUID NOT NULL REFERENCES certification_campaigns(id) ON DELETE CASCADE,
    grant_id        UUID NOT NULL REFERENCES access_grants(id),
    reviewer_id     UUID NOT NULL REFERENCES identities(id),
    recommendation  VARCHAR(10) NOT NULL CHECK (recommendation IN ('KEEP', 'REVOKE')),
    reasons         TEXT[] NOT NULL DEFAULT '{}',
    decision        VARCHAR(10) CHECK (decision IN ('KEEP', 'REVOKE')),
    comment         VARCHAR(500),
    decided_at      TIMESTAMPTZ,
    UNIQUE (campaign_id, grant_id)
);
CREATE INDEX ix_review_items_reviewer ON review_items (reviewer_id) WHERE decision IS NULL;

-- ---------------------------------------------------------------- lifecycle and provisioning
CREATE TABLE hr_import_runs (
    id          UUID PRIMARY KEY,
    file_name   VARCHAR(200),
    joiners     INT NOT NULL,
    movers      INT NOT NULL,
    leavers     INT NOT NULL,
    unchanged   INT NOT NULL,
    errors      JSONB NOT NULL DEFAULT '[]',
    run_by      UUID REFERENCES identities(id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Changes waiting to be pushed to downstream apps over SCIM. Claimed with FOR UPDATE SKIP LOCKED.
CREATE TABLE provisioning_jobs (
    id           BIGSERIAL PRIMARY KEY,
    app_id       UUID NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    identity_id  UUID NOT NULL REFERENCES identities(id),
    operation    VARCHAR(20) NOT NULL CHECK (operation IN ('UPSERT', 'DEACTIVATE')),
    status       VARCHAR(20) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'DONE', 'FAILED')),
    attempts     INT NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_error   VARCHAR(1000),
    remote_id    VARCHAR(200),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at  TIMESTAMPTZ
);
CREATE INDEX ix_provisioning_due ON provisioning_jobs (next_attempt_at) WHERE status = 'PENDING';

-- The id each downstream app gave our identity, so updates go to the right account.
CREATE TABLE app_accounts (
    app_id       UUID NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    identity_id  UUID NOT NULL REFERENCES identities(id),
    remote_id    VARCHAR(200) NOT NULL,
    active       BOOLEAN NOT NULL,
    synced_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (app_id, identity_id)
);

-- Bearer tokens for systems that provision INTO Janus over SCIM (for example Entra ID). Hash only.
CREATE TABLE scim_tokens (
    id           UUID PRIMARY KEY,
    name         VARCHAR(100) NOT NULL,
    token_hash   CHAR(64) NOT NULL UNIQUE,
    prefix       VARCHAR(16) NOT NULL,
    created_by   UUID REFERENCES identities(id),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ
);

-- ---------------------------------------------------------------- signing keys
CREATE TABLE signing_keys (
    kid          VARCHAR(64) PRIMARY KEY,
    private_key  TEXT NOT NULL,          -- PKCS#8, AES-GCM encrypted
    public_key   TEXT NOT NULL,          -- X.509 SubjectPublicKeyInfo, base64
    status       VARCHAR(10) NOT NULL CHECK (status IN ('ACTIVE', 'PREVIOUS', 'RETIRED')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    retired_at   TIMESTAMPTZ
);
CREATE UNIQUE INDEX uq_one_active_key ON signing_keys (status) WHERE status = 'ACTIVE';

-- ---------------------------------------------------------------- logs
CREATE TABLE sign_in_events (
    id            BIGSERIAL PRIMARY KEY,
    identity_id   UUID REFERENCES identities(id),
    username      VARCHAR(254) NOT NULL,
    client_id     VARCHAR(100),
    ip            VARCHAR(64),
    user_agent    VARCHAR(300),
    result        VARCHAR(20) NOT NULL CHECK (result IN ('SUCCESS', 'FAILURE', 'MFA_REQUIRED', 'MFA_FAILED', 'BLOCKED', 'NOT_ASSIGNED')),
    reason        VARCHAR(300),
    risk          VARCHAR(10),
    policies      JSONB NOT NULL DEFAULT '[]',     -- each policy evaluated and its outcome, including report-only
    at            TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_sign_ins_identity ON sign_in_events (identity_id, at DESC);
CREATE INDEX ix_sign_ins_at ON sign_in_events (at DESC);
CREATE INDEX ix_sign_ins_ip ON sign_in_events (ip, at DESC);

CREATE TABLE audit_events (
    id           BIGSERIAL PRIMARY KEY,
    actor_id     UUID,
    actor        VARCHAR(254) NOT NULL,       -- display form: a person, "system", "scim:<token name>", "hr-import"
    action       VARCHAR(60) NOT NULL,        -- identity.created, grant.revoked, policy.updated, ...
    target_type  VARCHAR(30),
    target_id    VARCHAR(100),
    target_name  VARCHAR(300),
    details      JSONB NOT NULL DEFAULT '{}',
    at           TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_audit_at ON audit_events (at DESC);
CREATE INDEX ix_audit_target ON audit_events (target_type, target_id);

-- The audit trail is append-only: auditors must be able to trust it was not edited.
CREATE FUNCTION audit_events_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only';
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER audit_events_no_update BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_append_only();

-- ---------------------------------------------------------------- Spring Authorization Server
-- From spring-security-oauth2-authorization-server 7.2, adapted for Postgres (text, timestamptz).
CREATE TABLE oauth2_registered_client (
    id varchar(100) NOT NULL,
    client_id varchar(100) NOT NULL,
    client_id_issued_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
    client_secret varchar(200) DEFAULT NULL,
    client_secret_expires_at timestamptz DEFAULT NULL,
    client_name varchar(200) NOT NULL,
    client_authentication_methods varchar(1000) NOT NULL,
    authorization_grant_types varchar(1000) NOT NULL,
    redirect_uris varchar(1000) DEFAULT NULL,
    post_logout_redirect_uris varchar(1000) DEFAULT NULL,
    scopes varchar(1000) NOT NULL,
    client_settings varchar(2000) NOT NULL,
    token_settings varchar(2000) NOT NULL,
    PRIMARY KEY (id)
);
CREATE UNIQUE INDEX uq_registered_client_id ON oauth2_registered_client (client_id);

CREATE TABLE oauth2_authorization (
    id varchar(100) NOT NULL,
    registered_client_id varchar(100) NOT NULL,
    principal_name varchar(200) NOT NULL,
    authorization_grant_type varchar(100) NOT NULL,
    authorized_scopes varchar(1000) DEFAULT NULL,
    attributes text DEFAULT NULL,
    state varchar(500) DEFAULT NULL,
    authorization_code_value text DEFAULT NULL,
    authorization_code_issued_at timestamptz DEFAULT NULL,
    authorization_code_expires_at timestamptz DEFAULT NULL,
    authorization_code_metadata text DEFAULT NULL,
    access_token_value text DEFAULT NULL,
    access_token_issued_at timestamptz DEFAULT NULL,
    access_token_expires_at timestamptz DEFAULT NULL,
    access_token_metadata text DEFAULT NULL,
    access_token_type varchar(100) DEFAULT NULL,
    access_token_scopes varchar(1000) DEFAULT NULL,
    oidc_id_token_value text DEFAULT NULL,
    oidc_id_token_issued_at timestamptz DEFAULT NULL,
    oidc_id_token_expires_at timestamptz DEFAULT NULL,
    oidc_id_token_metadata text DEFAULT NULL,
    refresh_token_value text DEFAULT NULL,
    refresh_token_issued_at timestamptz DEFAULT NULL,
    refresh_token_expires_at timestamptz DEFAULT NULL,
    refresh_token_metadata text DEFAULT NULL,
    user_code_value text DEFAULT NULL,
    user_code_issued_at timestamptz DEFAULT NULL,
    user_code_expires_at timestamptz DEFAULT NULL,
    user_code_metadata text DEFAULT NULL,
    device_code_value text DEFAULT NULL,
    device_code_issued_at timestamptz DEFAULT NULL,
    device_code_expires_at timestamptz DEFAULT NULL,
    device_code_metadata text DEFAULT NULL,
    PRIMARY KEY (id)
);
CREATE INDEX ix_oauth2_authorization_principal ON oauth2_authorization (principal_name);

CREATE TABLE oauth2_authorization_consent (
    registered_client_id varchar(100) NOT NULL,
    principal_name varchar(200) NOT NULL,
    authorities varchar(1000) NOT NULL,
    PRIMARY KEY (registered_client_id, principal_name)
);
