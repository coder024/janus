package io.janus.workload;

import io.janus.catalog.Catalog;
import io.janus.common.ApiException;
import io.janus.common.Audit;
import io.janus.common.Audit.Actor;
import io.janus.common.Crypto;
import io.janus.identity.Directory;
import io.janus.identity.Identity;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.OAuth2TokenFormat;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Non-human identities: service accounts, integrations and AI agents.
 *
 * Every workload has a person who is accountable for it (and optionally a backup), a stated purpose, an
 * end date, and only the API scopes it has been granted, each with a reason. It signs in with the OAuth
 * client credentials grant and gets short-lived tokens. An AI agent can also be allowed to act for a
 * signed-in person (token exchange): then it gets only scopes that both it and that person are allowed.
 * Suspending a workload revokes its tokens at once.
 */
@Service
public class Workloads {

    public static final Duration AGENT_TERM = Duration.ofDays(90);
    public static final Duration SERVICE_TERM = Duration.ofDays(365);
    public static final Duration HIGH_RISK_MAX = Duration.ofDays(90);
    public static final Duration UNUSED_AFTER = Duration.ofDays(30);
    public static final Duration SECRET_MAX_AGE = Duration.ofDays(90);
    public static final Duration ATTEST_EVERY = Duration.ofDays(90);

    public record Scope(UUID id, UUID appId, String appName, String name, String description, String risk, UUID entitlementId,
                        String entitlementName, int workloads) {}

    public record Workload(UUID id, String name, String kind, String purpose, String environment, UUID ownerId, String ownerName,
                           String ownerStatus, UUID backupOwnerId, String backupOwnerName, String status, String statusReason, String clientId,
                           Instant secretCreatedAt, boolean delegation, UUID hostAppId, String hostAppName, String model, String runtime,
                           int tokenMinutes, Instant expiresAt, Instant attestedAt, Instant lastUsedAt, Instant createdAt, int scopes,
                           int highRiskScopes) {
        public boolean usable(Instant now) {
            return "ACTIVE".equals(status) && expiresAt.isAfter(now);
        }
    }

    public record Grant(UUID scopeId, String scope, String appName, String risk, String description, String justification, String grantedBy,
                        Instant grantedAt, Instant expiresAt, Instant lastUsedAt, long uses) {}

    public record Event(long id, UUID workloadId, String workloadName, String clientId, String grantType, UUID onBehalfOf,
                        String onBehalfOfName, List<String> scopes, String result, String reason, String ip, Instant at) {}

    public record Created(Workload workload, String clientSecret) {}

    public record Input(String name, String kind, String purpose, String environment, UUID ownerId, UUID backupOwnerId, boolean delegation,
                        UUID hostAppId, String model, String runtime, Integer tokenMinutes, Instant expiresAt) {}

    private final JdbcClient db;
    private final Audit audit;
    private final Directory directory;
    private final Catalog catalog;
    private final RegisteredClientRepository clients;
    private final PasswordEncoder passwords;
    private final Clock clock;

    public Workloads(JdbcClient db, Audit audit, Directory directory, Catalog catalog, RegisteredClientRepository clients,
                     PasswordEncoder passwords, Clock clock) {
        this.db = db;
        this.audit = audit;
        this.directory = directory;
        this.catalog = catalog;
        this.clients = clients;
        this.passwords = passwords;
        this.clock = clock;
    }

    // ================================================================== scopes
    static final String SCOPE_SELECT = """
            SELECT s.id, s.app_id, a.name, s.name, s.description, s.risk, s.entitlement_id, e.name,
                   (SELECT count(*) FROM workload_grants g WHERE g.scope_id = s.id)
              FROM api_scopes s JOIN applications a ON a.id = s.app_id LEFT JOIN entitlements e ON e.id = s.entitlement_id
            """;

    static Scope scope(ResultSet rs, int i) throws SQLException {
        return new Scope(rs.getObject(1, UUID.class), rs.getObject(2, UUID.class), rs.getString(3), rs.getString(4), rs.getString(5),
                rs.getString(6), rs.getObject(7, UUID.class), rs.getString(8), rs.getInt(9));
    }

    public List<Scope> scopes(UUID appId) {
        return appId == null
                ? db.sql(SCOPE_SELECT + " ORDER BY a.name, s.name").query(Workloads::scope).list()
                : db.sql(SCOPE_SELECT + " WHERE s.app_id = ? ORDER BY s.name").param(appId).query(Workloads::scope).list();
    }

    public Scope scope(UUID id) {
        return db.sql(SCOPE_SELECT + " WHERE s.id = ?").param(id).query(Workloads::scope).optional()
                .orElseThrow(() -> ApiException.notFound("Scope"));
    }

    /** Scopes are named "<app>:<action>", e.g. kosh:refunds.create. The app part is derived from the app's name. */
    @Transactional
    public Scope createScope(UUID appId, String action, String description, String risk, UUID entitlementId, Actor actor) {
        var app = catalog.app(appId);
        String a = action == null ? "" : action.strip().toLowerCase(Locale.ROOT);
        if (!a.matches("[a-z][a-z0-9_.-]{1,60}")) {
            throw ApiException.badRequest("INVALID_SCOPE", "Name the action in lower case, like refunds.read or payouts.create");
        }
        if (!Set.of("LOW", "MEDIUM", "HIGH").contains(risk)) throw ApiException.badRequest("INVALID_RISK", "Risk is LOW, MEDIUM or HIGH");
        if (entitlementId != null && !catalog.entitlement(entitlementId).appId().equals(appId)) {
            throw ApiException.badRequest("INVALID_ENTITLEMENT", "The entitlement must belong to " + app.name());
        }
        String name = prefix(app.name()) + ":" + a;
        UUID id = UUID.randomUUID();
        try {
            db.sql("INSERT INTO api_scopes (id, app_id, name, description, risk, entitlement_id) VALUES (?, ?, ?, ?, ?, ?)")
                    .params(id, appId, name, blank(description), risk, entitlementId).update();
        } catch (org.springframework.dao.DuplicateKeyException e) {
            throw ApiException.conflict("SCOPE_EXISTS", name + " already exists");
        }
        audit.record(actor, "scope.created", "application", appId, app.name(), Map.of("scope", name, "risk", risk));
        return scope(id);
    }

    @Transactional
    public void deleteScope(UUID id, Actor actor) {
        Scope s = scope(id);
        List<UUID> affected = db.sql("SELECT workload_id FROM workload_grants WHERE scope_id = ?").param(id).query(UUID.class).list();
        db.sql("DELETE FROM api_scopes WHERE id = ?").param(id).update();
        affected.forEach(this::syncClient);
        audit.record(actor, "scope.deleted", "application", s.appId(), s.appName(), Map.of("scope", s.name(), "workloadsAffected", affected.size()));
    }

    public static String prefix(String appName) {
        String p = appName.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]+", "-").replaceAll("(^-|-$)", "");
        return p.isEmpty() ? "app" : p;
    }

    // ================================================================== workloads
    static final String SELECT = """
            SELECT w.id, w.name, w.kind, w.purpose, w.environment, w.owner_id, o.display_name, o.status, w.backup_owner_id, b.display_name,
                   w.status, w.status_reason, w.client_id, w.secret_created_at, w.delegation, w.host_app_id, h.name, w.model, w.runtime,
                   w.token_minutes, w.expires_at, w.attested_at, w.last_used_at, w.created_at,
                   (SELECT count(*) FROM workload_grants g WHERE g.workload_id = w.id AND (g.expires_at IS NULL OR g.expires_at > now())),
                   (SELECT count(*) FROM workload_grants g JOIN api_scopes s ON s.id = g.scope_id
                     WHERE g.workload_id = w.id AND s.risk = 'HIGH' AND (g.expires_at IS NULL OR g.expires_at > now()))
              FROM workloads w JOIN identities o ON o.id = w.owner_id LEFT JOIN identities b ON b.id = w.backup_owner_id
              LEFT JOIN applications h ON h.id = w.host_app_id
            """;

    static Workload map(ResultSet rs, int i) throws SQLException {
        return new Workload(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3), rs.getString(4), rs.getString(5),
                rs.getObject(6, UUID.class), rs.getString(7), rs.getString(8), rs.getObject(9, UUID.class), rs.getString(10), rs.getString(11),
                rs.getString(12), rs.getString(13), ts(rs, 14), rs.getBoolean(15), rs.getObject(16, UUID.class), rs.getString(17),
                rs.getString(18), rs.getString(19), rs.getInt(20), ts(rs, 21), ts(rs, 22), ts(rs, 23), ts(rs, 24), rs.getInt(25), rs.getInt(26));
    }

    static Instant ts(ResultSet rs, int i) throws SQLException {
        Timestamp t = rs.getTimestamp(i);
        return t == null ? null : t.toInstant();
    }

    public List<Workload> list(String kind, String status, UUID ownerId) {
        return db.sql(SELECT + """
                 WHERE (?::text IS NULL OR w.kind = ?) AND (?::text IS NULL OR w.status = ?) AND (?::uuid IS NULL OR w.owner_id = ? OR w.backup_owner_id = ?)
                 ORDER BY w.status = 'RETIRED', w.name
                """).params(kind, kind, status, status, ownerId, ownerId, ownerId).query(Workloads::map).list();
    }

    public Workload get(UUID id) {
        return db.sql(SELECT + " WHERE w.id = ?").param(id).query(Workloads::map).optional().orElseThrow(() -> ApiException.notFound("Workload"));
    }

    public Optional<Workload> byClientId(String clientId) {
        return db.sql(SELECT + " WHERE w.client_id = ?").param(clientId).query(Workloads::map).optional();
    }

    public List<Grant> grants(UUID workloadId) {
        return db.sql("""
                SELECT g.scope_id, s.name, a.name, s.risk, s.description, g.justification, g.granted_by, g.granted_at, g.expires_at, g.last_used_at, g.uses
                  FROM workload_grants g JOIN api_scopes s ON s.id = g.scope_id JOIN applications a ON a.id = s.app_id
                 WHERE g.workload_id = ? ORDER BY a.name, s.name
                """).param(workloadId).query((rs, i) -> new Grant(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3), rs.getString(4),
                rs.getString(5), rs.getString(6), rs.getString(7), ts(rs, 8), ts(rs, 9), ts(rs, 10), rs.getLong(11))).list();
    }

    void validate(Input in, boolean creating) {
        if (in.name() == null || !in.name().strip().matches("[A-Za-z0-9][A-Za-z0-9 ._-]{1,118}")) {
            throw ApiException.badRequest("INVALID_NAME", "Give it a name of 2 to 120 letters, digits, spaces, dots, dashes or underscores");
        }
        if (!Set.of("AI_AGENT", "SERVICE", "INTEGRATION").contains(in.kind())) throw ApiException.badRequest("INVALID_KIND", "Kind is AI_AGENT, SERVICE or INTEGRATION");
        if (in.purpose() == null || in.purpose().strip().length() < 10) {
            throw ApiException.badRequest("PURPOSE_REQUIRED", "Describe what it does in a sentence. Reviewers and auditors read this.");
        }
        if (in.environment() != null && !Set.of("PRODUCTION", "STAGING", "DEVELOPMENT").contains(in.environment())) {
            throw ApiException.badRequest("INVALID_ENVIRONMENT", "Environment is PRODUCTION, STAGING or DEVELOPMENT");
        }
        checkOwner(in.ownerId(), "owner");
        if (in.backupOwnerId() != null) {
            checkOwner(in.backupOwnerId(), "backup owner");
            if (in.backupOwnerId().equals(in.ownerId())) throw ApiException.badRequest("SAME_OWNER", "The backup owner must be someone else");
        }
        if (in.delegation()) {
            if (!"AI_AGENT".equals(in.kind())) throw ApiException.badRequest("DELEGATION_AGENTS_ONLY", "Only AI agents can act for a person");
            if (in.hostAppId() == null || catalog.app(in.hostAppId()).clientId() == null) {
                throw ApiException.badRequest("HOST_APP_REQUIRED", "Choose the application whose signed-in users the agent works for (it must use OpenID Connect)");
            }
        }
        if (in.tokenMinutes() != null && (in.tokenMinutes() < 1 || in.tokenMinutes() > 60)) {
            throw ApiException.badRequest("INVALID_TOKEN_LIFETIME", "Tokens last 1 to 60 minutes");
        }
        Duration max = "AI_AGENT".equals(in.kind()) ? AGENT_TERM : SERVICE_TERM;
        if (in.expiresAt() != null && (in.expiresAt().isBefore(clock.instant()) || in.expiresAt().isAfter(clock.instant().plus(max).plus(Duration.ofDays(1))))) {
            throw ApiException.badRequest("INVALID_END_DATE", "Choose an end date within " + max.toDays() + " days. Owners extend it when they confirm it's still needed.");
        }
    }

    void checkOwner(UUID id, String what) {
        if (id == null) throw ApiException.badRequest("OWNER_REQUIRED", "Every non-human identity needs a person who is accountable for it");
        Identity o = directory.get(id);
        if (!o.active() || "SERVICE".equals(o.employeeType())) {
            throw ApiException.badRequest("INVALID_OWNER", "The " + what + " must be an active person");
        }
    }

    @Transactional
    public Created create(Input in, Actor actor) {
        validate(in, true);
        UUID id = UUID.randomUUID();
        String clientId = ("AI_AGENT".equals(in.kind()) ? "agent-" : "svc-") + prefix(in.name()) + "-" + Crypto.randomToken(4).toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "x");
        String secret = "jws_" + Crypto.randomToken(32);
        int minutes = in.tokenMinutes() != null ? in.tokenMinutes() : "AI_AGENT".equals(in.kind()) ? 5 : 15;
        Instant expires = in.expiresAt() != null ? in.expiresAt() : clock.instant().plus("AI_AGENT".equals(in.kind()) ? AGENT_TERM : SERVICE_TERM);
        try {
            db.sql("""
                    INSERT INTO workloads (id, name, kind, purpose, environment, owner_id, backup_owner_id, client_id, delegation, host_app_id, model,
                                           runtime, token_minutes, expires_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """).params(id, in.name().strip(), in.kind(), in.purpose().strip(), in.environment() == null ? "PRODUCTION" : in.environment(),
                    in.ownerId(), in.backupOwnerId(), clientId, in.delegation(), in.delegation() ? in.hostAppId() : null, blank(in.model()),
                    blank(in.runtime()), minutes, Timestamp.from(expires)).update();
        } catch (org.springframework.dao.DuplicateKeyException e) {
            throw ApiException.conflict("NAME_TAKEN", "There's already a workload called " + in.name().strip());
        }
        clients.save(RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(clientId)
                .clientName(in.name().strip())
                .clientSecret(passwords.encode(secret))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_POST)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .clientSettings(ClientSettings.builder().requireAuthorizationConsent(false).build())
                .tokenSettings(tokenSettings(minutes))
                .build());
        Workload w = get(id);
        syncClient(id);
        audit.record(actor, "workload.created", "workload", id, w.name(), Map.of("kind", w.kind(), "owner", w.ownerName(),
                "purpose", w.purpose(), "delegation", w.delegation(), "expiresAt", w.expiresAt().toString(), "clientId", clientId));
        return new Created(get(id), secret);
    }

    @Transactional
    public Workload update(UUID id, Input in, Actor actor) {
        Workload cur = get(id);
        if ("RETIRED".equals(cur.status())) throw ApiException.conflict("RETIRED", "A retired workload can't change");
        Input fixed = new Input(in.name(), cur.kind(), in.purpose(), in.environment(), in.ownerId(), in.backupOwnerId(), in.delegation(),
                in.hostAppId(), in.model(), in.runtime(), in.tokenMinutes(), in.expiresAt() != null ? in.expiresAt() : cur.expiresAt());
        validate(fixed, false);
        db.sql("""
                UPDATE workloads SET name = ?, purpose = ?, environment = ?, owner_id = ?, backup_owner_id = ?, delegation = ?, host_app_id = ?,
                       model = ?, runtime = ?, token_minutes = coalesce(?, token_minutes), expires_at = ? WHERE id = ?
                """).params(fixed.name().strip(), fixed.purpose().strip(), fixed.environment() == null ? cur.environment() : fixed.environment(),
                fixed.ownerId(), fixed.backupOwnerId(), fixed.delegation(), fixed.delegation() ? fixed.hostAppId() : null, blank(fixed.model()),
                blank(fixed.runtime()), fixed.tokenMinutes(), Timestamp.from(fixed.expiresAt()), id).update();
        syncClient(id);
        Workload w = get(id);
        Map<String, Object> changes = new LinkedHashMap<>();
        if (!cur.ownerId().equals(w.ownerId())) changes.put("owner", List.of(cur.ownerName(), w.ownerName()));
        if (cur.delegation() != w.delegation()) changes.put("delegation", List.of(cur.delegation(), w.delegation()));
        if (cur.tokenMinutes() != w.tokenMinutes()) changes.put("tokenMinutes", List.of(cur.tokenMinutes(), w.tokenMinutes()));
        if (!cur.expiresAt().equals(w.expiresAt())) changes.put("expiresAt", List.of(cur.expiresAt().toString(), w.expiresAt().toString()));
        audit.record(actor, "workload.updated", "workload", id, w.name(), changes);
        return w;
    }

    /** Grants an API scope, with a reason. High-risk scopes always end, within 90 days. */
    @Transactional
    public Workload grant(UUID id, UUID scopeId, String justification, Instant expiresAt, Actor actor) {
        Workload w = get(id);
        if (!"ACTIVE".equals(w.status())) throw ApiException.conflict("NOT_ACTIVE", w.name() + " is " + w.status().toLowerCase(Locale.ROOT));
        Scope s = scope(scopeId);
        if (justification == null || justification.strip().length() < 10) {
            throw ApiException.badRequest("JUSTIFICATION_REQUIRED", "Say why it needs " + s.name() + ". Reviewers see this.");
        }
        Instant now = clock.instant();
        if ("HIGH".equals(s.risk())) {
            if (expiresAt == null) expiresAt = now.plus(Duration.ofDays(30));
            if (expiresAt.isAfter(now.plus(HIGH_RISK_MAX))) {
                throw ApiException.badRequest("HIGH_RISK_TOO_LONG", s.name() + " is high risk: grant it for at most 90 days");
            }
        }
        if (expiresAt != null && !expiresAt.isAfter(now)) throw ApiException.badRequest("INVALID_END_DATE", "The end date is in the past");
        if (expiresAt != null && expiresAt.isAfter(w.expiresAt())) expiresAt = w.expiresAt();
        db.sql("""
                INSERT INTO workload_grants (workload_id, scope_id, justification, granted_by, expires_at) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT (workload_id, scope_id) DO UPDATE SET justification = EXCLUDED.justification, granted_by = EXCLUDED.granted_by,
                       granted_at = now(), expires_at = EXCLUDED.expires_at
                """).params(id, scopeId, justification.strip(), actor.name(), expiresAt == null ? null : Timestamp.from(expiresAt)).update();
        syncClient(id);
        audit.record(actor, "workload.scope_granted", "workload", id, w.name(), Map.of("scope", s.name(), "risk", s.risk(),
                "justification", justification.strip(), "expiresAt", expiresAt == null ? "" : expiresAt.toString()));
        return get(id);
    }

    @Transactional
    public Workload revoke(UUID id, UUID scopeId, String reason, Actor actor) {
        Workload w = get(id);
        Scope s = scope(scopeId);
        int n = db.sql("DELETE FROM workload_grants WHERE workload_id = ? AND scope_id = ?").params(id, scopeId).update();
        if (n == 0) throw ApiException.notFound("Grant");
        syncClient(id);
        audit.record(actor, "workload.scope_revoked", "workload", id, w.name(), Map.of("scope", s.name(), "reason", reason == null ? "" : reason));
        return get(id);
    }

    @Transactional
    public String rotateSecret(UUID id, Actor actor) {
        Workload w = get(id);
        if ("RETIRED".equals(w.status())) throw ApiException.conflict("RETIRED", "A retired workload has no credentials");
        RegisteredClient c = clients.findByClientId(w.clientId());
        String secret = "jws_" + Crypto.randomToken(32);
        clients.save(RegisteredClient.from(c).clientSecret(passwords.encode(secret)).build());
        db.sql("UPDATE workloads SET secret_created_at = now() WHERE id = ?").param(id).update();
        audit.record(actor, "workload.secret_rotated", "workload", id, w.name());
        return secret;
    }

    /** The kill switch: no new tokens, and every token it holds stops working at introspection. */
    @Transactional
    public Workload suspend(UUID id, String reason, Actor actor) {
        Workload w = get(id);
        if (reason == null || reason.isBlank()) throw ApiException.badRequest("REASON_REQUIRED", "Say why. The owner sees this.");
        if (!"ACTIVE".equals(w.status())) throw ApiException.conflict("NOT_ACTIVE", w.name() + " isn't active");
        db.sql("UPDATE workloads SET status = 'SUSPENDED', status_reason = ? WHERE id = ?").params(reason.strip(), id).update();
        int revoked = revokeTokens(w.clientId());
        audit.record(actor, "workload.suspended", "workload", id, w.name(), Map.of("reason", reason.strip(), "tokensRevoked", revoked));
        return get(id);
    }

    @Transactional
    public Workload resume(UUID id, Actor actor) {
        Workload w = get(id);
        if (!"SUSPENDED".equals(w.status())) throw ApiException.conflict("NOT_SUSPENDED", w.name() + " isn't suspended");
        if (!"ACTIVE".equals(w.ownerStatus())) throw ApiException.conflict("OWNER_GONE", "Give it an active owner first");
        db.sql("UPDATE workloads SET status = 'ACTIVE', status_reason = NULL WHERE id = ?").param(id).update();
        audit.record(actor, "workload.resumed", "workload", id, w.name());
        return get(id);
    }

    @Transactional
    public Workload retire(UUID id, String reason, Actor actor) {
        Workload w = get(id);
        if ("RETIRED".equals(w.status())) return w;
        db.sql("UPDATE workloads SET status = 'RETIRED', status_reason = ? WHERE id = ?").params(blank(reason), id).update();
        int scopes = db.sql("DELETE FROM workload_grants WHERE workload_id = ?").param(id).update();
        int revoked = revokeTokens(w.clientId());
        RegisteredClient c = clients.findByClientId(w.clientId());
        if (c != null) {
            // Keep the client row (its history refers to it) but make it unusable.
            clients.save(RegisteredClient.from(c).clientSecret(passwords.encode(Crypto.randomToken(32))).scopes(Set::clear).build());
        }
        audit.record(actor, "workload.retired", "workload", id, w.name(), Map.of("reason", reason == null ? "" : reason,
                "scopesRemoved", scopes, "tokensRevoked", revoked));
        return get(id);
    }

    /** The owner confirms it's still needed: the next confirmation is due in 90 days, and the end date moves on. */
    @Transactional
    public Workload attest(UUID id, Actor actor, UUID actorId, boolean admin) {
        Workload w = get(id);
        if (!admin && !actorId.equals(w.ownerId()) && !actorId.equals(w.backupOwnerId())) {
            throw ApiException.forbidden("NOT_OWNER", "Only its owners can confirm it's still needed");
        }
        if (!"ACTIVE".equals(w.status())) throw ApiException.conflict("NOT_ACTIVE", w.name() + " isn't active");
        Instant newEnd = clock.instant().plus("AI_AGENT".equals(w.kind()) ? AGENT_TERM : SERVICE_TERM);
        db.sql("UPDATE workloads SET attested_at = now(), expires_at = greatest(expires_at, ?) WHERE id = ?").params(Timestamp.from(newEnd), id).update();
        audit.record(actor, "workload.attested", "workload", id, w.name(), Map.of("expiresAt", newEnd.toString()));
        return get(id);
    }

    /**
     * Someone left: their workloads go to the backup owner, else to their manager. With neither, the workload
     * is suspended, because nobody would answer for what it does.
     */
    @Transactional
    public int ownerLeft(UUID identityId, UUID managerId, Actor actor) {
        List<Workload> owned = db.sql(SELECT + " WHERE w.owner_id = ? AND w.status <> 'RETIRED'").param(identityId).query(Workloads::map).list();
        for (Workload w : owned) {
            UUID next = w.backupOwnerId() != null && directory.find(w.backupOwnerId()).map(Identity::active).orElse(false) ? w.backupOwnerId()
                    : managerId != null && directory.find(managerId).map(Identity::active).orElse(false) ? managerId : null;
            if (next != null) {
                db.sql("UPDATE workloads SET owner_id = ?, backup_owner_id = CASE WHEN backup_owner_id = ? THEN NULL ELSE backup_owner_id END WHERE id = ?")
                        .params(next, next, w.id()).update();
                audit.record(actor, "workload.owner_transferred", "workload", w.id(), w.name(), Map.of("from", w.ownerName(),
                        "to", directory.get(next).displayName(), "reason", "Owner left"));
            } else {
                db.sql("UPDATE workloads SET status = CASE WHEN status = 'ACTIVE' THEN 'SUSPENDED' ELSE status END, status_reason = ? WHERE id = ?")
                        .params("Owner " + w.ownerName() + " left and there's no one to take over", w.id()).update();
                revokeTokens(w.clientId());
                audit.record(actor, "workload.suspended", "workload", w.id(), w.name(), Map.of("reason", "Owner left with no backup owner or manager"));
            }
        }
        db.sql("UPDATE workloads SET backup_owner_id = NULL WHERE backup_owner_id = ?").param(identityId).update();
        return owned.size();
    }

    int revokeTokens(String clientId) {
        return db.sql("DELETE FROM oauth2_authorization WHERE registered_client_id = (SELECT id FROM oauth2_registered_client WHERE client_id = ?)")
                .param(clientId).update();
    }

    /** Keeps the OAuth client in step: only active, unexpired grants are requestable scopes. */
    void syncClient(UUID id) {
        Workload w = get(id);
        RegisteredClient c = clients.findByClientId(w.clientId());
        if (c == null) return;
        List<String> scopes = db.sql("""
                SELECT s.name FROM workload_grants g JOIN api_scopes s ON s.id = g.scope_id
                 WHERE g.workload_id = ? AND (g.expires_at IS NULL OR g.expires_at > now())
                """).param(id).query(String.class).list();
        clients.save(RegisteredClient.from(c)
                .scopes(s -> { s.clear(); s.addAll(scopes); })
                .authorizationGrantTypes(g -> {
                    g.clear();
                    g.add(AuthorizationGrantType.CLIENT_CREDENTIALS);
                    if (w.delegation()) g.add(AuthorizationGrantType.TOKEN_EXCHANGE);
                })
                .tokenSettings(tokenSettings(w.tokenMinutes()))
                .build());
    }

    static TokenSettings tokenSettings(int minutes) {
        return TokenSettings.builder().accessTokenFormat(OAuth2TokenFormat.SELF_CONTAINED).accessTokenTimeToLive(Duration.ofMinutes(minutes)).build();
    }

    /** Daily: grants past their end date stop being requestable. */
    @Transactional
    public int expireGrants() {
        List<UUID> ids = db.sql("SELECT DISTINCT workload_id FROM workload_grants WHERE expires_at <= now()").query(UUID.class).list();
        int n = db.sql("DELETE FROM workload_grants WHERE expires_at <= now()").update();
        ids.forEach(this::syncClient);
        if (n > 0) audit.record(Actor.of("lifecycle"), "workload.grants_expired", "workload", null, null, Map.of("grants", n, "workloads", ids.size()));
        return n;
    }

    // ================================================================== tokens
    /** Records a token issued or refused, and usage of each scope. Runs in its own transaction from the token endpoint. */
    @Transactional
    public void recordToken(Workload w, String grantType, UUID onBehalfOf, List<String> scopes, boolean issued, String reason, String ip) {
        db.sql("""
                INSERT INTO workload_events (workload_id, client_id, grant_type, on_behalf_of, scopes, result, reason, ip) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """).params(w == null ? null : w.id(), w == null ? "unknown" : w.clientId(), grantType, onBehalfOf, scopes.toArray(new String[0]),
                issued ? "ISSUED" : "DENIED", reason, ip).update();
        if (issued && w != null) {
            db.sql("UPDATE workloads SET last_used_at = now() WHERE id = ?").param(w.id()).update();
            db.sql("""
                    UPDATE workload_grants g SET last_used_at = now(), uses = uses + 1
                      FROM api_scopes s WHERE s.id = g.scope_id AND g.workload_id = ? AND s.name = ANY(?)
                    """).params(w.id(), scopes.toArray(new String[0])).update();
        }
    }

    /** Scopes this person could use themselves: they hold the scope's entitlement, or (without one) any access to its app. */
    public List<String> deniedForPerson(UUID identityId, List<String> scopes) {
        List<String> denied = new ArrayList<>();
        for (String name : scopes) {
            Boolean ok = db.sql("""
                    SELECT CASE WHEN s.entitlement_id IS NOT NULL
                                THEN EXISTS (SELECT 1 FROM access_grants g WHERE g.identity_id = ? AND g.entitlement_id = s.entitlement_id AND g.revoked_at IS NULL)
                                ELSE EXISTS (SELECT 1 FROM access_grants g JOIN entitlements e ON e.id = g.entitlement_id
                                              WHERE g.identity_id = ? AND e.app_id = s.app_id AND g.revoked_at IS NULL) END
                      FROM api_scopes s WHERE s.name = ?
                    """).params(identityId, identityId, name).query(Boolean.class).optional().orElse(false);
            if (!ok) denied.add(name);
        }
        return denied;
    }

    /** Scopes requested that aren't currently granted (e.g. a grant ended since the client was synced). */
    public List<String> notGranted(UUID workloadId, List<String> scopes) {
        List<String> granted = db.sql("""
                SELECT s.name FROM workload_grants g JOIN api_scopes s ON s.id = g.scope_id
                 WHERE g.workload_id = ? AND (g.expires_at IS NULL OR g.expires_at > now())
                """).param(workloadId).query(String.class).list();
        return scopes.stream().filter(s -> !granted.contains(s)).toList();
    }

    public List<String> audiences(List<String> scopes) {
        return scopes.stream().map(s -> s.contains(":") ? s.substring(0, s.indexOf(':')) : s).distinct().toList();
    }

    public List<Event> events(UUID workloadId, int limit) {
        return db.sql("""
                SELECT e.id, e.workload_id, w.name, e.client_id, e.grant_type, e.on_behalf_of, i.display_name, e.scopes, e.result, e.reason, e.ip, e.at
                  FROM workload_events e LEFT JOIN workloads w ON w.id = e.workload_id LEFT JOIN identities i ON i.id = e.on_behalf_of
                 WHERE (?::uuid IS NULL OR e.workload_id = ?) ORDER BY e.at DESC, e.id DESC LIMIT ?
                """).params(workloadId, workloadId, Math.min(Math.max(limit, 1), 500)).query((rs, i) -> new Event(rs.getLong(1),
                rs.getObject(2, UUID.class), rs.getString(3), rs.getString(4), rs.getString(5), rs.getObject(6, UUID.class), rs.getString(7),
                Arrays.asList((String[]) rs.getArray(8).getArray()), rs.getString(9), rs.getString(10), rs.getString(11), ts(rs, 12))).list();
    }

    // ================================================================== least privilege
    public record Finding(String type, String severity, UUID workloadId, String workloadName, String scope, UUID scopeId, String message,
                          String action) {}

    /** What to tighten: unused scopes, idle workloads, old secrets, missing confirmations, owners who left. */
    public List<Finding> findings() {
        Instant now = clock.instant();
        List<Finding> out = new ArrayList<>();
        for (Workload w : list(null, "ACTIVE", null)) {
            if (!"ACTIVE".equals(w.ownerStatus())) {
                out.add(new Finding("ORPHANED", "HIGH", w.id(), w.name(), null, null, "Its owner " + w.ownerName() + " is no longer active.", "Assign an owner"));
            }
            if (w.expiresAt().isBefore(now.plus(Duration.ofDays(14)))) {
                out.add(new Finding("EXPIRING", "MEDIUM", w.id(), w.name(), null, null,
                        "Stops working " + (w.expiresAt().isBefore(now) ? "now" : "in " + Duration.between(now, w.expiresAt()).toDays() + " days") + ".",
                        "Owner confirms it's still needed"));
            }
            if (w.attestedAt().isBefore(now.minus(ATTEST_EVERY))) {
                out.add(new Finding("ATTESTATION_DUE", "MEDIUM", w.id(), w.name(), null, null,
                        "Owner hasn't confirmed it's needed for " + Duration.between(w.attestedAt(), now).toDays() + " days.", "Ask the owner to confirm"));
            }
            if (w.secretCreatedAt().isBefore(now.minus(SECRET_MAX_AGE))) {
                out.add(new Finding("STALE_SECRET", "MEDIUM", w.id(), w.name(), null, null,
                        "Its client secret is " + Duration.between(w.secretCreatedAt(), now).toDays() + " days old.", "Rotate the secret"));
            }
            Instant since = w.lastUsedAt() != null ? w.lastUsedAt() : w.createdAt();
            if (since.isBefore(now.minus(UNUSED_AFTER))) {
                out.add(new Finding("IDLE", "LOW", w.id(), w.name(), null, null,
                        w.lastUsedAt() == null ? "Never used since it was created " + Duration.between(w.createdAt(), now).toDays() + " days ago."
                                : "Not used for " + Duration.between(w.lastUsedAt(), now).toDays() + " days.", "Retire it"));
            }
            for (Grant g : grants(w.id())) {
                Instant used = g.lastUsedAt() != null ? g.lastUsedAt() : g.grantedAt();
                if (used.isBefore(now.minus(UNUSED_AFTER))) {
                    out.add(new Finding("UNUSED_SCOPE", "HIGH".equals(g.risk()) ? "HIGH" : "LOW", w.id(), w.name(), g.scope(), g.scopeId(),
                            g.lastUsedAt() == null ? "Granted " + Duration.between(g.grantedAt(), now).toDays() + " days ago and never used."
                                    : "Not used for " + Duration.between(g.lastUsedAt(), now).toDays() + " days.", "Remove the scope"));
                }
                if ("AI_AGENT".equals(w.kind()) && "HIGH".equals(g.risk()) && !w.delegation()) {
                    out.add(new Finding("AGENT_ACTS_ALONE", "HIGH", w.id(), w.name(), g.scope(), g.scopeId(),
                            "An AI agent holds a high-risk scope for itself, with no person behind each use.", "Let it act only for a signed-in person"));
                }
            }
        }
        out.sort((a, b) -> rank(b.severity()) - rank(a.severity()));
        return out;
    }

    static int rank(String s) {
        return switch (s) { case "HIGH" -> 3; case "MEDIUM" -> 2; default -> 1; };
    }

    static String blank(String s) {
        return s == null || s.isBlank() ? null : s.strip();
    }
}
