package io.janus.lifecycle;

import io.janus.catalog.Grants;
import io.janus.catalog.Grants.GrantOptions;
import io.janus.common.ApiException;
import io.janus.common.Audit;
import io.janus.common.Audit.Actor;
import io.janus.identity.Directory;
import io.janus.identity.Identity;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.json.JsonMapper;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Birthright access: rules that give everyone matching some attributes the access their job needs,
 * from day one, and take it away when they no longer match (a mover changes department).
 * Only grants with source BIRTHRIGHT are ever removed by rules; requested access is left alone.
 */
@Service
public class BirthrightRules {

    public static final Set<String> ATTRIBUTES = Set.of("department", "title", "location", "employeeType");
    public static final Set<String> OPERATORS = Set.of("EQUALS", "IN", "NOT_EQUALS", "STARTS_WITH");

    public record Condition(String attribute, String operator, List<String> values) {}

    public record Rule(UUID id, String name, String description, List<Condition> conditions, boolean enabled,
                       List<UUID> entitlementIds, List<String> entitlementNames) {}

    public record Outcome(int granted, int revoked, List<String> skipped) {
        static final Outcome NONE = new Outcome(0, 0, List.of());
    }

    private final JdbcClient db;
    private final JsonMapper json;
    private final Grants grants;
    private final Directory directory;
    private final Audit audit;

    public BirthrightRules(JdbcClient db, JsonMapper json, Grants grants, Directory directory, Audit audit) {
        this.db = db;
        this.json = json;
        this.grants = grants;
        this.directory = directory;
        this.audit = audit;
    }

    public List<Rule> rules() {
        Map<UUID, List<Object[]>> ents = new HashMap<>();
        db.sql("""
                SELECT r.rule_id, e.id, a.name || ' / ' || e.name FROM birthright_rule_entitlements r
                  JOIN entitlements e ON e.id = r.entitlement_id JOIN applications a ON a.id = e.app_id ORDER BY 3
                """).query((rs, i) -> new Object[]{rs.getObject(1, UUID.class), rs.getObject(2, UUID.class), rs.getString(3)})
                .list().forEach(r -> ents.computeIfAbsent((UUID) r[0], k -> new ArrayList<>()).add(r));
        return db.sql("SELECT id, name, description, conditions::text, enabled FROM birthright_rules ORDER BY created_at")
                .query((rs, i) -> {
                    UUID id = rs.getObject(1, UUID.class);
                    List<Object[]> e = ents.getOrDefault(id, List.of());
                    return new Rule(id, rs.getString(2), rs.getString(3),
                            List.of(json.readValue(rs.getString(4), Condition[].class)), rs.getBoolean(5),
                            e.stream().map(x -> (UUID) x[1]).toList(), e.stream().map(x -> (String) x[2]).toList());
                }).list();
    }

    public Rule rule(UUID id) {
        return rules().stream().filter(r -> r.id().equals(id)).findFirst().orElseThrow(() -> ApiException.notFound("Rule"));
    }

    public static boolean matches(Identity identity, List<Condition> conditions) {
        for (Condition c : conditions) {
            String v = identity.attribute(c.attribute());
            boolean ok = switch (c.operator()) {
                case "EQUALS", "IN" -> v != null && c.values().stream().anyMatch(v::equalsIgnoreCase);
                case "NOT_EQUALS" -> v == null || c.values().stream().noneMatch(v::equalsIgnoreCase);
                case "STARTS_WITH" -> v != null && c.values().stream().anyMatch(p -> v.toLowerCase().startsWith(p.toLowerCase()));
                default -> false;
            };
            if (!ok) return false;
        }
        return true;
    }

    static void validate(List<Condition> conditions) {
        for (Condition c : conditions) {
            if (!ATTRIBUTES.contains(c.attribute())) throw ApiException.badRequest("INVALID_ATTRIBUTE", "Rules can match on " + ATTRIBUTES);
            if (!OPERATORS.contains(c.operator())) throw ApiException.badRequest("INVALID_OPERATOR", "Operator must be one of " + OPERATORS);
            if (c.values() == null || c.values().isEmpty() || c.values().stream().anyMatch(s -> s == null || s.isBlank())) {
                throw ApiException.badRequest("VALUES_REQUIRED", "Each condition needs at least one value");
            }
        }
    }

    @Transactional
    public Rule save(UUID id, String name, String description, List<Condition> conditions, boolean enabled,
                     List<UUID> entitlementIds, Actor actor) {
        if (name == null || name.isBlank()) throw ApiException.badRequest("NAME_REQUIRED", "A rule needs a name");
        List<Condition> conds = conditions == null ? List.of() : conditions;
        validate(conds);
        if (entitlementIds == null || entitlementIds.isEmpty()) throw ApiException.badRequest("ENTITLEMENTS_REQUIRED", "Choose the access this rule gives");
        UUID rid = id == null ? UUID.randomUUID() : id;
        if (id == null) {
            db.sql("INSERT INTO birthright_rules (id, name, description, conditions, enabled) VALUES (?, ?, ?, ?::jsonb, ?)")
                    .params(rid, name.strip(), description, json.writeValueAsString(conds), enabled).update();
        } else {
            if (db.sql("UPDATE birthright_rules SET name = ?, description = ?, conditions = ?::jsonb, enabled = ? WHERE id = ?")
                    .params(name.strip(), description, json.writeValueAsString(conds), enabled, rid).update() == 0) {
                throw ApiException.notFound("Rule");
            }
            db.sql("DELETE FROM birthright_rule_entitlements WHERE rule_id = ?").param(rid).update();
        }
        for (UUID e : entitlementIds) {
            db.sql("INSERT INTO birthright_rule_entitlements (rule_id, entitlement_id) VALUES (?, ?)").params(rid, e).update();
        }
        audit.record(actor, id == null ? "rule.created" : "rule.updated", "rule", rid, name,
                Map.of("conditions", conds, "entitlements", entitlementIds.stream().map(UUID::toString).toList(), "enabled", enabled));
        return rule(rid);
    }

    @Transactional
    public void delete(UUID id, Actor actor) {
        Rule r = rule(id);
        db.sql("DELETE FROM birthright_rules WHERE id = ?").param(id).update();
        audit.record(actor, "rule.deleted", "rule", id, r.name());
    }

    /** Identities a set of conditions would match, without changing anything. */
    public List<Identity> preview(List<Condition> conditions) {
        validate(conditions);
        return db.sql("SELECT " + Identity.COLUMNS + " FROM identities WHERE status = 'ACTIVE' ORDER BY display_name")
                .query(Identity::map).list().stream().filter(i -> matches(i, conditions)).toList();
    }

    /**
     * Brings one identity's birthright access in line with the rules: grants what's missing, revokes
     * birthright access it no longer qualifies for. Only ACTIVE identities receive access.
     */
    @Transactional
    public Outcome reconcile(UUID identityId, Actor actor) {
        Identity identity = directory.get(identityId);
        if (!identity.active()) return Outcome.NONE;
        Map<UUID, UUID> desired = new HashMap<>();   // entitlement -> rule
        for (Rule r : rules()) {
            if (r.enabled() && matches(identity, r.conditions())) {
                for (UUID e : r.entitlementIds()) desired.putIfAbsent(e, r.id());
            }
        }
        int granted = 0, revoked = 0;
        List<String> skipped = new ArrayList<>();
        for (Grants.Grant g : grants.activeFor(identityId)) {
            if ("BIRTHRIGHT".equals(g.source()) && !desired.containsKey(g.entitlementId())) {
                if (grants.revoke(g.id(), "No longer matches a birthright rule", actor)) revoked++;
            }
        }
        for (var e : desired.entrySet()) {
            if (grants.active(identityId, e.getKey()).isPresent()) continue;
            try {
                grants.grant(identityId, e.getKey(), new GrantOptions("BIRTHRIGHT", e.getValue(), null, null, false), actor);
                granted++;
            } catch (ApiException ex) {
                skipped.add(ex.getMessage());
                audit.record(actor, "birthright.skipped", "identity", identityId, identity.username(), Map.of("reason", ex.getMessage()));
            }
        }
        return new Outcome(granted, revoked, skipped);
    }

    /** Re-applies every rule to every active identity, e.g. after a rule changes. */
    public Outcome reconcileAll(Actor actor) {
        int g = 0, r = 0;
        List<String> skipped = new ArrayList<>();
        for (UUID id : db.sql("SELECT id FROM identities WHERE status = 'ACTIVE'").query(UUID.class).list()) {
            Outcome o = reconcile(id, actor);
            g += o.granted();
            r += o.revoked();
            skipped.addAll(o.skipped());
        }
        return new Outcome(g, r, skipped);
    }
}
