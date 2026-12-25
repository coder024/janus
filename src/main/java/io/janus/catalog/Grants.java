package io.janus.catalog;

import io.janus.common.ApiException;
import io.janus.common.Audit;
import io.janus.common.Audit.Actor;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * The only code that gives or takes access. Every change is checked against separation-of-duties
 * policies, audited, revokes affected tokens, and queues provisioning to the downstream app.
 */
@Service
public class Grants {

    public record Grant(UUID id, UUID identityId, String identityName, String username, UUID entitlementId,
                        String entitlementName, String entitlementValue, String risk, UUID appId, String appName,
                        String source, UUID ruleId, UUID requestId, Instant grantedAt, Instant expiresAt, Instant lastUsedAt,
                        Instant revokedAt, String revokedReason) {}

    public record Conflict(UUID policyId, String policyName, String enforcement, UUID heldEntitlementId, String heldEntitlementName) {}

    private static final String SELECT = """
            SELECT g.id, g.identity_id, i.display_name, i.username, g.entitlement_id, e.name AS ent_name, e.value, e.risk,
                   a.id AS app_id, a.name AS app_name, g.source, g.rule_id, g.request_id, g.granted_at, g.expires_at,
                   g.last_used_at, g.revoked_at, g.revoked_reason
              FROM access_grants g
              JOIN identities i ON i.id = g.identity_id
              JOIN entitlements e ON e.id = g.entitlement_id
              JOIN applications a ON a.id = e.app_id
            """;

    private final JdbcClient db;
    private final Audit audit;

    public Grants(JdbcClient db, Audit audit) {
        this.db = db;
        this.audit = audit;
    }

    static Instant ts(java.sql.ResultSet rs, String c) throws java.sql.SQLException {
        Timestamp t = rs.getTimestamp(c);
        return t == null ? null : t.toInstant();
    }

    private static Grant map(java.sql.ResultSet rs, int i) throws java.sql.SQLException {
        return new Grant(rs.getObject("id", UUID.class), rs.getObject("identity_id", UUID.class), rs.getString("display_name"),
                rs.getString("username"), rs.getObject("entitlement_id", UUID.class), rs.getString("ent_name"), rs.getString("value"),
                rs.getString("risk"), rs.getObject("app_id", UUID.class), rs.getString("app_name"), rs.getString("source"),
                rs.getObject("rule_id", UUID.class), rs.getObject("request_id", UUID.class), ts(rs, "granted_at"),
                ts(rs, "expires_at"), ts(rs, "last_used_at"), ts(rs, "revoked_at"), rs.getString("revoked_reason"));
    }

    public List<Grant> activeFor(UUID identityId) {
        return db.sql(SELECT + " WHERE g.identity_id = ? AND g.revoked_at IS NULL ORDER BY lower(a.name), lower(e.name)")
                .param(identityId).query(Grants::map).list();
    }

    public List<Grant> historyFor(UUID identityId) {
        return db.sql(SELECT + " WHERE g.identity_id = ? AND g.revoked_at IS NOT NULL ORDER BY g.revoked_at DESC LIMIT 50")
                .param(identityId).query(Grants::map).list();
    }

    public List<Grant> activeForApp(UUID appId) {
        return db.sql(SELECT + " WHERE a.id = ? AND g.revoked_at IS NULL ORDER BY lower(i.display_name), lower(e.name)")
                .param(appId).query(Grants::map).list();
    }

    public List<Grant> activeForEntitlement(UUID entitlementId) {
        return db.sql(SELECT + " WHERE g.entitlement_id = ? AND g.revoked_at IS NULL").param(entitlementId).query(Grants::map).list();
    }

    public Optional<Grant> find(UUID grantId) {
        return db.sql(SELECT + " WHERE g.id = ?").param(grantId).query(Grants::map).optional();
    }

    public Optional<Grant> active(UUID identityId, UUID entitlementId) {
        return db.sql(SELECT + " WHERE g.identity_id = ? AND g.entitlement_id = ? AND g.revoked_at IS NULL")
                .params(identityId, entitlementId).query(Grants::map).optional();
    }

    /** Entitlement values this identity holds in the app behind clientId: the "roles" claim. */
    public List<String> roleValues(UUID identityId, String clientId) {
        return db.sql("""
                SELECT e.value FROM access_grants g JOIN entitlements e ON e.id = g.entitlement_id
                  JOIN applications a ON a.id = e.app_id
                 WHERE g.identity_id = ? AND a.client_id = ? AND g.revoked_at IS NULL ORDER BY e.value
                """).params(identityId, clientId).query(String.class).list();
    }

    public boolean assignedToApp(UUID identityId, UUID appId) {
        return db.sql("""
                SELECT EXISTS (SELECT 1 FROM access_grants g JOIN entitlements e ON e.id = g.entitlement_id
                                WHERE g.identity_id = ? AND e.app_id = ? AND g.revoked_at IS NULL)
                """).params(identityId, appId).query(Boolean.class).single();
    }

    public void markUsed(UUID identityId, String clientId) {
        db.sql("""
                UPDATE access_grants g SET last_used_at = now()
                  FROM entitlements e JOIN applications a ON a.id = e.app_id
                 WHERE g.entitlement_id = e.id AND a.client_id = ? AND g.identity_id = ? AND g.revoked_at IS NULL
                """).params(clientId, identityId).update();
    }

    /** SoD policies that granting this entitlement would break, given what the identity holds now. */
    public List<Conflict> conflicts(UUID identityId, UUID entitlementId) {
        return db.sql("""
                SELECT p.id, p.name, p.enforcement, held.id, held.name
                  FROM sod_policies p
                  JOIN entitlements held ON held.id = CASE WHEN p.entitlement_a = ? THEN p.entitlement_b ELSE p.entitlement_a END
                 WHERE (p.entitlement_a = ? OR p.entitlement_b = ?)
                   AND EXISTS (SELECT 1 FROM access_grants g WHERE g.identity_id = ? AND g.entitlement_id = held.id AND g.revoked_at IS NULL)
                """).params(entitlementId, entitlementId, entitlementId, identityId)
                .query((rs, i) -> new Conflict(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3),
                        rs.getObject(4, UUID.class), rs.getString(5))).list();
    }

    public record GrantOptions(String source, UUID ruleId, UUID requestId, Instant expiresAt, boolean overrideSod) {
        public static GrantOptions manual() { return new GrantOptions("MANUAL", null, null, null, false); }
    }

    /**
     * Grants access. Fails with SOD_CONFLICT when a BLOCK policy would be broken (unless overrideSod,
     * which is audited). Returns the existing grant if the identity already holds it.
     */
    @Transactional
    public Grant grant(UUID identityId, UUID entitlementId, GrantOptions opts, Actor actor) {
        Optional<Grant> existing = active(identityId, entitlementId);
        if (existing.isPresent()) {
            if (opts.expiresAt() != null && existing.get().expiresAt() != null && opts.expiresAt().isAfter(existing.get().expiresAt())) {
                db.sql("UPDATE access_grants SET expires_at = ? WHERE id = ?").params(Timestamp.from(opts.expiresAt()), existing.get().id()).update();
            }
            return find(existing.get().id()).orElseThrow();
        }
        String status = db.sql("SELECT status FROM identities WHERE id = ? FOR UPDATE").param(identityId).query(String.class)
                .optional().orElseThrow(() -> ApiException.notFound("Identity"));
        if ("TERMINATED".equals(status)) throw ApiException.conflict("IDENTITY_TERMINATED", "This identity has left; access can't be granted");
        List<Conflict> conflicts = conflicts(identityId, entitlementId);
        Optional<Conflict> blocking = conflicts.stream().filter(c -> "BLOCK".equals(c.enforcement())).findFirst();
        if (blocking.isPresent() && !opts.overrideSod()) {
            Conflict c = blocking.get();
            throw ApiException.conflict("SOD_CONFLICT", "Blocked by \"" + c.policyName() + "\": already holds " + c.heldEntitlementName());
        }
        UUID id = UUID.randomUUID();
        db.sql("""
                INSERT INTO access_grants (id, identity_id, entitlement_id, source, rule_id, request_id, granted_by, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """).params(id, identityId, entitlementId, opts.source(), opts.ruleId(), opts.requestId(), actor.id(),
                opts.expiresAt() == null ? null : Timestamp.from(opts.expiresAt())).update();
        Grant g = find(id).orElseThrow();
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("identity", g.username());
        details.put("source", opts.source());
        if (opts.expiresAt() != null) details.put("expiresAt", opts.expiresAt().toString());
        if (!conflicts.isEmpty()) details.put("sodConflicts", conflicts.stream().map(Conflict::policyName).toList());
        if (blocking.isPresent()) details.put("sodOverride", true);
        audit.record(actor, "grant.created", "grant", id, g.appName() + " / " + g.entitlementName(), details);
        queueProvisioning(g.appId(), identityId);
        return g;
    }

    /** Revokes a grant. Ends the identity's tokens for that app so the change applies at the next sign-in or refresh. */
    @Transactional
    public boolean revoke(UUID grantId, String reason, Actor actor) {
        Optional<Grant> g = find(grantId);
        if (g.isEmpty() || g.get().revokedAt() != null) return false;
        int n = db.sql("""
                UPDATE access_grants SET revoked_at = now(), revoked_by = ?, revoked_reason = ? WHERE id = ? AND revoked_at IS NULL
                """).params(actor.id(), reason, grantId).update();
        if (n == 0) return false;
        Grant grant = g.get();
        db.sql("""
                DELETE FROM oauth2_authorization
                 WHERE principal_name = ? AND registered_client_id IN (
                       SELECT c.id FROM oauth2_registered_client c JOIN applications a ON a.client_id = c.client_id WHERE a.id = ?)
                """).params(grant.identityId().toString(), grant.appId()).update();
        audit.record(actor, "grant.revoked", "grant", grantId, grant.appName() + " / " + grant.entitlementName(),
                Map.of("identity", grant.username(), "reason", reason == null ? "" : reason));
        queueProvisioning(grant.appId(), grant.identityId());
        return true;
    }

    public int revokeAll(UUID identityId, String reason, Actor actor) {
        int n = 0;
        for (Grant g : activeFor(identityId)) if (revoke(g.id(), reason, actor)) n++;
        return n;
    }

    /** Queues a SCIM sync for this person in this app, if the app is provisioned. Repeated changes collapse into one job. */
    public void queueProvisioning(UUID appId, UUID identityId) {
        db.sql("""
                INSERT INTO provisioning_jobs (app_id, identity_id, operation)
                SELECT ?, ?, 'UPSERT' FROM applications a WHERE a.id = ? AND a.provisioning
                   AND NOT EXISTS (SELECT 1 FROM provisioning_jobs j WHERE j.app_id = ? AND j.identity_id = ? AND j.status = 'PENDING' AND j.attempts = 0)
                """).params(appId, identityId, appId, appId, identityId).update();
    }

    public void queueProvisioningForAllApps(UUID identityId) {
        db.sql("""
                SELECT DISTINCT a.id FROM applications a
                  LEFT JOIN app_accounts acc ON acc.app_id = a.id AND acc.identity_id = ?
                 WHERE a.provisioning AND (acc.identity_id IS NOT NULL OR EXISTS (
                       SELECT 1 FROM access_grants g JOIN entitlements e ON e.id = g.entitlement_id
                        WHERE e.app_id = a.id AND g.identity_id = ? AND g.revoked_at IS NULL))
                """).params(identityId, identityId).query(UUID.class).list()
                .forEach(app -> queueProvisioning(app, identityId));
    }
}
