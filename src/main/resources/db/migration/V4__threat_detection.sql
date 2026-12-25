-- Identity threat detection and response (ITDR): detections, alerts, incidents, response actions,
-- SIEM export (Splunk HTTP Event Collector, signed webhooks) and Shared Signals to connected apps.

-- Where the sign-in came from, as told by a trusted proxy header (e.g. Cloudflare's CF-IPCountry).
ALTER TABLE sign_in_events ADD COLUMN country CHAR(2);

-- ---------------------------------------------------------------- events from other products
-- Security events pushed by other systems, e.g. Rampart's privileged-access audit trail.
CREATE TABLE external_events (
    id            BIGSERIAL PRIMARY KEY,
    source        VARCHAR(40)  NOT NULL,              -- "rampart"
    external_id   VARCHAR(100) NOT NULL,              -- the event's id in the source, for idempotent delivery
    type          VARCHAR(60)  NOT NULL,              -- secret.revealed, checkout.approved, ...
    actor         VARCHAR(254),                       -- usually an email address
    identity_id   UUID REFERENCES identities(id),     -- matched by username, when the actor is one of ours
    ip            VARCHAR(64),
    target        VARCHAR(300),
    details       JSONB NOT NULL DEFAULT '{}',
    at            TIMESTAMPTZ NOT NULL,
    received_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (source, external_id)
);
CREATE INDEX ix_external_events_at ON external_events (at DESC);
CREATE INDEX ix_external_events_identity ON external_events (identity_id, at DESC);

-- ---------------------------------------------------------------- detections
CREATE TABLE detection_rules (
    key             VARCHAR(40) PRIMARY KEY,
    name            VARCHAR(120) NOT NULL,
    description     VARCHAR(500) NOT NULL,
    source          VARCHAR(20) NOT NULL,             -- SIGN_IN, GOVERNANCE, WORKLOAD, VAULT
    severity        VARCHAR(10) NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    threshold       INT NOT NULL CHECK (threshold > 0),
    window_minutes  INT NOT NULL CHECK (window_minutes BETWEEN 1 AND 129600),
    mitre_technique VARCHAR(20),
    mitre_name      VARCHAR(120),
    mitre_tactic    VARCHAR(60),
    enabled         BOOLEAN NOT NULL DEFAULT true,
    auto_response   TEXT[] NOT NULL DEFAULT '{}',     -- REVOKE_SESSIONS, SUSPEND_IDENTITY, BLOCK_IP, SUSPEND_WORKLOAD
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO detection_rules (key, name, description, source, severity, threshold, window_minutes, mitre_technique, mitre_name, mitre_tactic, auto_response) VALUES
('brute_force', 'Password guessing on one account',
 'Many wrong passwords for one username in a short time.', 'SIGN_IN', 'MEDIUM', 8, 10, 'T1110.001', 'Brute Force: Password Guessing', 'Credential Access', '{}'),
('password_spray', 'Password spraying',
 'One IP address trying passwords against many different accounts.', 'SIGN_IN', 'HIGH', 5, 15, 'T1110.003', 'Brute Force: Password Spraying', 'Credential Access', '{BLOCK_IP}'),
('success_after_failures', 'Sign-in succeeded after repeated failures',
 'A correct password right after a run of wrong ones: the guessing may have worked.', 'SIGN_IN', 'HIGH', 5, 30, 'T1078', 'Valid Accounts', 'Initial Access', '{REVOKE_SESSIONS}'),
('mfa_failures', 'Repeated MFA failures after a correct password',
 'Someone has this person''s password and keeps failing the second factor.', 'SIGN_IN', 'HIGH', 4, 15, 'T1621', 'Multi-Factor Authentication Request Generation', 'Credential Access', '{}'),
('impossible_travel', 'Impossible travel',
 'Two successful sign-ins from places too far apart to travel between in the time.', 'SIGN_IN', 'HIGH', 900, 1440, 'T1078', 'Valid Accounts', 'Initial Access', '{REVOKE_SESSIONS}'),
('disabled_account_sign_in', 'Sign-in attempt on a disabled account',
 'Someone tried to sign in as a person who has left or been suspended.', 'SIGN_IN', 'MEDIUM', 1, 60, 'T1078', 'Valid Accounts', 'Initial Access', '{}'),
('dormant_account', 'Dormant account signed in',
 'A sign-in by someone who hadn''t signed in for a long time.', 'SIGN_IN', 'LOW', 90, 60, 'T1078', 'Valid Accounts', 'Persistence', '{}'),
('privilege_outside_process', 'Privileged access granted outside the request process',
 'An administrator role or a high-risk entitlement given directly, or a separation-of-duties block overridden.', 'GOVERNANCE', 'MEDIUM', 1, 60, 'T1098', 'Account Manipulation', 'Persistence', '{}'),
('workload_scope_probing', 'Workload probing for permissions',
 'A service account or AI agent keeps asking for scopes it does not hold.', 'WORKLOAD', 'MEDIUM', 5, 10, 'T1069', 'Permission Groups Discovery', 'Discovery', '{}'),
('workload_new_ip', 'Workload credentials used from a new IP',
 'A workload''s secret was used from an address it has not used in 30 days: the secret may have leaked.', 'WORKLOAD', 'MEDIUM', 1, 60, 'T1550.001', 'Use Alternate Authentication Material: Application Access Token', 'Lateral Movement', '{}'),
('vault_reveal_off_hours', 'Privileged password revealed out of hours',
 'A Rampart password was shown outside working hours.', 'VAULT', 'MEDIUM', 1, 60, 'T1555', 'Credentials from Password Stores', 'Credential Access', '{}'),
('vault_reveal_while_risky', 'Privileged password revealed by a person under investigation',
 'Someone with an open security incident revealed a privileged password in Rampart.', 'VAULT', 'CRITICAL', 1, 60, 'T1555', 'Credentials from Password Stores', 'Credential Access', '{REVOKE_SESSIONS}'),
('vault_rotation_failing', 'Privileged password not under control',
 'Rampart failed to rotate a password: the account may have been changed by someone else.', 'VAULT', 'LOW', 2, 1440, 'T1098', 'Account Manipulation', 'Persistence', '{}');

-- ---------------------------------------------------------------- incidents
CREATE TABLE incidents (
    id               UUID PRIMARY KEY,
    number           BIGSERIAL UNIQUE,
    title            VARCHAR(300) NOT NULL,
    severity         VARCHAR(10) NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    status           VARCHAR(20) NOT NULL DEFAULT 'NEW' CHECK (status IN ('NEW', 'INVESTIGATING', 'CONTAINED', 'RESOLVED')),
    resolution       VARCHAR(20) CHECK (resolution IN ('TRUE_POSITIVE', 'BENIGN', 'FALSE_POSITIVE')),
    subject_type     VARCHAR(10) NOT NULL CHECK (subject_type IN ('IDENTITY', 'WORKLOAD', 'IP', 'ACCOUNT')),
    subject_key      VARCHAR(300) NOT NULL,          -- identity/workload id, IP address, or a username we don't know
    subject_name     VARCHAR(300) NOT NULL,
    identity_id      UUID REFERENCES identities(id),
    workload_id      UUID REFERENCES workloads(id),
    assignee_id      UUID REFERENCES identities(id),
    opened_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_alert_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    acknowledged_at  TIMESTAMPTZ,
    contained_at     TIMESTAMPTZ,
    resolved_at      TIMESTAMPTZ
);
-- New alerts about the same subject join its open incident instead of opening another.
CREATE UNIQUE INDEX uq_open_incident ON incidents (subject_type, subject_key) WHERE status <> 'RESOLVED';
CREATE INDEX ix_incidents_open ON incidents (status, severity);
CREATE INDEX ix_incidents_identity ON incidents (identity_id) WHERE status <> 'RESOLVED';

CREATE TABLE alerts (
    id            UUID PRIMARY KEY,
    rule_key      VARCHAR(40) NOT NULL REFERENCES detection_rules(key),
    severity      VARCHAR(10) NOT NULL,
    incident_id   UUID NOT NULL REFERENCES incidents(id),
    subject_type  VARCHAR(10) NOT NULL,
    subject_key   VARCHAR(300) NOT NULL,
    subject_name  VARCHAR(300) NOT NULL,
    ip            VARCHAR(64),
    summary       VARCHAR(500) NOT NULL,
    evidence      JSONB NOT NULL DEFAULT '{}',
    at            TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_alerts_dedupe ON alerts (rule_key, subject_key, at DESC);
CREATE INDEX ix_alerts_incident ON alerts (incident_id, at);
CREATE INDEX ix_alerts_at ON alerts (at DESC);

-- What happened to an incident, in order: alerts joining, status changes, notes, response actions.
CREATE TABLE incident_events (
    id           BIGSERIAL PRIMARY KEY,
    incident_id  UUID NOT NULL REFERENCES incidents(id),
    kind         VARCHAR(10) NOT NULL CHECK (kind IN ('ALERT', 'STATUS', 'NOTE', 'ACTION', 'ASSIGN')),
    actor        VARCHAR(254) NOT NULL,
    text         VARCHAR(2000) NOT NULL,
    details      JSONB NOT NULL DEFAULT '{}',
    at           TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_incident_events ON incident_events (incident_id, id);

-- Addresses refused at sign-in and at the token endpoint, usually by an incident response.
CREATE TABLE blocked_ips (
    ip           VARCHAR(64) PRIMARY KEY,
    reason       VARCHAR(300) NOT NULL,
    incident_id  UUID REFERENCES incidents(id),
    created_by   VARCHAR(254) NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ
);

-- ---------------------------------------------------------------- SIEM export
CREATE TABLE siem_destinations (
    id                UUID PRIMARY KEY,
    name              VARCHAR(120) NOT NULL,
    kind              VARCHAR(20) NOT NULL CHECK (kind IN ('SPLUNK_HEC', 'WEBHOOK')),
    url               VARCHAR(500) NOT NULL,
    secret            TEXT NOT NULL,          -- AES-GCM encrypted HEC token, or webhook signing secret
    splunk_index      VARCHAR(80),
    enabled           BOOLEAN NOT NULL DEFAULT true,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_success_at   TIMESTAMPTZ,
    last_error        VARCHAR(500),
    last_error_at     TIMESTAMPTZ,
    delivered         BIGINT NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX uq_siem_destination_name ON siem_destinations (lower(name));

-- One row per event per enabled destination, written by triggers in the same transaction as the event,
-- so nothing is lost if Janus stops; removed once the destination accepts it.
CREATE TABLE siem_outbox (
    id              BIGSERIAL PRIMARY KEY,
    destination_id  UUID NOT NULL REFERENCES siem_destinations(id) ON DELETE CASCADE,
    source          VARCHAR(20) NOT NULL,     -- sign_in, audit, workload, external, alert, incident
    source_id       VARCHAR(60) NOT NULL,
    attempts        INT NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_siem_outbox_due ON siem_outbox (destination_id, next_attempt_at, id);

CREATE FUNCTION siem_enqueue() RETURNS trigger AS $$
BEGIN
    INSERT INTO siem_outbox (destination_id, source, source_id)
    SELECT d.id, TG_ARGV[0], NEW.id::text FROM siem_destinations d WHERE d.enabled;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER siem_sign_in AFTER INSERT ON sign_in_events FOR EACH ROW EXECUTE FUNCTION siem_enqueue('sign_in');
CREATE TRIGGER siem_audit AFTER INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION siem_enqueue('audit');
CREATE TRIGGER siem_workload AFTER INSERT ON workload_events FOR EACH ROW EXECUTE FUNCTION siem_enqueue('workload');
CREATE TRIGGER siem_external AFTER INSERT ON external_events FOR EACH ROW EXECUTE FUNCTION siem_enqueue('external');
CREATE TRIGGER siem_alert AFTER INSERT ON alerts FOR EACH ROW EXECUTE FUNCTION siem_enqueue('alert');
CREATE TRIGGER siem_incident AFTER INSERT ON incident_events FOR EACH ROW EXECUTE FUNCTION siem_enqueue('incident');

-- ---------------------------------------------------------------- Shared Signals (CAEP / RISC)
-- Apps that want to hear, within seconds, when Janus ends a session, disables an account or changes a risk level.
CREATE TABLE signal_receivers (
    id              UUID PRIMARY KEY,
    name            VARCHAR(120) NOT NULL,
    app_id          UUID REFERENCES applications(id) ON DELETE SET NULL,
    endpoint        VARCHAR(500) NOT NULL,       -- RFC 8935 push endpoint
    audience        VARCHAR(300) NOT NULL,       -- "aud" of every Security Event Token sent to it
    enabled         BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_success_at TIMESTAMPTZ,
    last_error      VARCHAR(500),
    last_error_at   TIMESTAMPTZ,
    delivered       BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE signal_outbox (
    id              BIGSERIAL PRIMARY KEY,
    receiver_id     UUID NOT NULL REFERENCES signal_receivers(id) ON DELETE CASCADE,
    event_type      VARCHAR(200) NOT NULL,
    subject_email   VARCHAR(254) NOT NULL,
    payload         JSONB NOT NULL DEFAULT '{}',
    reason          VARCHAR(300),
    attempts        INT NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_signal_outbox_due ON signal_outbox (next_attempt_at, id);

-- What each receiver was told, kept after delivery, for the console and for audits.
CREATE TABLE signal_log (
    id            BIGSERIAL PRIMARY KEY,
    receiver_id   UUID NOT NULL REFERENCES signal_receivers(id) ON DELETE CASCADE,
    jti           VARCHAR(64) NOT NULL,
    event_type    VARCHAR(200) NOT NULL,
    subject_email VARCHAR(254) NOT NULL,
    reason        VARCHAR(300),
    status        INT,
    at            TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_signal_log ON signal_log (receiver_id, at DESC);

-- ---------------------------------------------------------------- the security events API
-- Other systems (Rampart, firewalls, HR tools) send their security events to Janus with a client-credentials
-- token carrying janus-soc:events.write. Register them as workloads and grant that scope.
INSERT INTO applications (id, name, description, sensitivity)
VALUES ('00000000-0000-4000-8000-00000000050c', 'Janus SOC', 'Security events API: connected systems send their audit events here for threat detection', 'HIGH')
ON CONFLICT DO NOTHING;
INSERT INTO api_scopes (id, app_id, name, description, risk)
SELECT '00000000-0000-4000-8000-00000000050d', id, 'janus-soc:events.write', 'Send security events to Janus for detection and SIEM export', 'MEDIUM'
  FROM applications WHERE id = '00000000-0000-4000-8000-00000000050c'
ON CONFLICT DO NOTHING;
