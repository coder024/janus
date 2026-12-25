package io.janus.governance;

import io.janus.catalog.Catalog;
import io.janus.common.ApiException;
import io.janus.common.Audit;
import io.janus.common.Audit.Actor;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Toxic combinations: pairs of entitlements one person must not hold together (e.g. create payouts + approve payouts). */
@Service
public class SeparationOfDuties {

    public record Policy(UUID id, String name, String description, UUID entitlementA, String nameA, UUID entitlementB, String nameB,
                         String enforcement, int violations) {}

    public record Violation(UUID policyId, String policyName, UUID identityId, String identityName, String username,
                            String entitlementA, String entitlementB) {}

    private final JdbcClient db;
    private final Catalog catalog;
    private final Audit audit;

    public SeparationOfDuties(JdbcClient db, Catalog catalog, Audit audit) {
        this.db = db;
        this.catalog = catalog;
        this.audit = audit;
    }

    public List<Policy> policies() {
        return db.sql("""
                SELECT p.id, p.name, p.description, p.entitlement_a, aa.name || ' / ' || ea.name, p.entitlement_b, ab.name || ' / ' || eb.name,
                       p.enforcement,
                       (SELECT count(*) FROM access_grants g1 JOIN access_grants g2 ON g2.identity_id = g1.identity_id
                         WHERE g1.entitlement_id = p.entitlement_a AND g2.entitlement_id = p.entitlement_b
                           AND g1.revoked_at IS NULL AND g2.revoked_at IS NULL)::int
                  FROM sod_policies p
                  JOIN entitlements ea ON ea.id = p.entitlement_a JOIN applications aa ON aa.id = ea.app_id
                  JOIN entitlements eb ON eb.id = p.entitlement_b JOIN applications ab ON ab.id = eb.app_id
                 ORDER BY p.created_at
                """).query((rs, i) -> new Policy(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3), rs.getObject(4, UUID.class),
                rs.getString(5), rs.getObject(6, UUID.class), rs.getString(7), rs.getString(8), rs.getInt(9))).list();
    }

    @Transactional
    public Policy create(String name, String description, UUID a, UUID b, String enforcement, Actor actor) {
        if (name == null || name.isBlank()) throw ApiException.badRequest("NAME_REQUIRED", "A policy needs a name");
        if (a == null || b == null || a.equals(b)) throw ApiException.badRequest("TWO_ENTITLEMENTS", "Choose two different entitlements");
        catalog.entitlement(a);
        catalog.entitlement(b);
        if (!List.of("BLOCK", "WARN").contains(enforcement)) throw ApiException.badRequest("INVALID_ENFORCEMENT", "Enforcement must be BLOCK or WARN");
        UUID id = UUID.randomUUID();
        db.sql("INSERT INTO sod_policies (id, name, description, entitlement_a, entitlement_b, enforcement) VALUES (?, ?, ?, ?, ?, ?)")
                .params(id, name.strip(), description, a, b, enforcement).update();
        audit.record(actor, "sod_policy.created", "sod_policy", id, name, Map.of("enforcement", enforcement));
        return policies().stream().filter(p -> p.id().equals(id)).findFirst().orElseThrow();
    }

    @Transactional
    public void delete(UUID id, Actor actor) {
        db.sql("DELETE FROM sod_policies WHERE id = ?").param(id).update();
        audit.record(actor, "sod_policy.deleted", "sod_policy", id, null);
    }

    /** People who hold both sides of a policy right now (granted before the policy existed, or by override). */
    public List<Violation> violations() {
        return db.sql("""
                SELECT p.id, p.name, i.id, i.display_name, i.username, ea.name, eb.name
                  FROM sod_policies p
                  JOIN access_grants g1 ON g1.entitlement_id = p.entitlement_a AND g1.revoked_at IS NULL
                  JOIN access_grants g2 ON g2.entitlement_id = p.entitlement_b AND g2.revoked_at IS NULL AND g2.identity_id = g1.identity_id
                  JOIN identities i ON i.id = g1.identity_id
                  JOIN entitlements ea ON ea.id = p.entitlement_a
                  JOIN entitlements eb ON eb.id = p.entitlement_b
                 ORDER BY p.name, i.display_name
                """).query((rs, i) -> new Violation(rs.getObject(1, UUID.class), rs.getString(2), rs.getObject(3, UUID.class),
                rs.getString(4), rs.getString(5), rs.getString(6), rs.getString(7))).list();
    }
}
