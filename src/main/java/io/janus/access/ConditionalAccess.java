package io.janus.access;

import io.janus.catalog.Catalog.Application;
import io.janus.common.ApiException;
import io.janus.common.Audit;
import io.janus.common.Audit.Actor;
import io.janus.common.Net;
import io.janus.identity.Identity;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.json.JsonMapper;

import java.sql.Array;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Conditional Access: who may sign in to what, from where, at what risk, and whether MFA is required.
 *
 * Every policy whose conditions all match applies. Any matching BLOCK wins; otherwise any matching
 * REQUIRE_MFA means MFA; otherwise the sign-in is allowed. REPORT_ONLY policies are evaluated and
 * recorded in the sign-in log but never enforced, so a policy can be tried safely before turning it on.
 */
@Service
public class ConditionalAccess {

    public enum Decision { ALLOW, REQUIRE_MFA, BLOCK }

    /** What to evaluate. app == null means the Janus console itself. */
    public record Context(Identity identity, List<UUID> groupIds, Application app, String ip, Risk.Level risk) {}

    public record Conditions(List<UUID> includeGroups, List<UUID> excludeGroups, List<String> consoleRoles,
                             List<String> employeeTypes, String apps, List<UUID> appIds, String locations, List<String> riskLevels) {
        public Conditions {
            includeGroups = includeGroups == null ? List.of() : List.copyOf(includeGroups);
            excludeGroups = excludeGroups == null ? List.of() : List.copyOf(excludeGroups);
            consoleRoles = consoleRoles == null ? List.of() : List.copyOf(consoleRoles);
            employeeTypes = employeeTypes == null ? List.of() : List.copyOf(employeeTypes);
            apps = apps == null ? "ALL" : apps;
            appIds = appIds == null ? List.of() : List.copyOf(appIds);
            locations = locations == null ? "ANY" : locations;
            riskLevels = riskLevels == null ? List.of() : List.copyOf(riskLevels);
        }
    }

    public record Policy(UUID id, String name, String description, String state, Conditions conditions, String grantControl) {}

    public record PolicyResult(UUID id, String name, String state, boolean matched, String control, boolean enforced, String why) {}

    public record Result(Decision decision, List<PolicyResult> policies) {
        public List<String> enforcedNames() {
            return policies.stream().filter(PolicyResult::enforced).map(PolicyResult::name).toList();
        }
    }

    public record Location(UUID id, String name, List<String> cidrs, boolean trusted) {}

    private static final Set<String> APP_SCOPES = Set.of("ALL", "SELECTED", "CONSOLE", "HIGH_SENSITIVITY");

    private final JdbcClient db;
    private final JsonMapper json;
    private final Audit audit;

    public ConditionalAccess(JdbcClient db, JsonMapper json, Audit audit) {
        this.db = db;
        this.json = json;
        this.audit = audit;
    }

    // ------------------------------------------------------------------ evaluation
    public Result evaluate(Context ctx) {
        List<Location> locations = locations();
        boolean trusted = ctx.ip() != null && locations.stream().filter(Location::trusted)
                .anyMatch(l -> l.cidrs().stream().anyMatch(c -> Net.inCidr(ctx.ip(), c)));
        List<PolicyResult> results = new ArrayList<>();
        boolean block = false, mfa = false;
        for (Policy p : policies()) {
            if ("OFF".equals(p.state())) continue;
            String miss = mismatch(p.conditions(), ctx, trusted);
            boolean matched = miss == null;
            boolean enforced = matched && "ON".equals(p.state());
            if (enforced) {
                if ("BLOCK".equals(p.grantControl())) block = true;
                else mfa = true;
            }
            results.add(new PolicyResult(p.id(), p.name(), p.state(), matched, p.grantControl(), enforced,
                    matched ? "All conditions matched" : miss));
        }
        Decision d = block ? Decision.BLOCK : mfa ? Decision.REQUIRE_MFA : Decision.ALLOW;
        return new Result(d, results);
    }

    /** Null when every condition matches; otherwise a sentence saying which one didn't. */
    static String mismatch(Conditions c, Context ctx, boolean trustedLocation) {
        Identity who = ctx.identity();
        if (!c.includeGroups().isEmpty() && c.includeGroups().stream().noneMatch(ctx.groupIds()::contains)) {
            return "Not in an included group";
        }
        if (c.excludeGroups().stream().anyMatch(ctx.groupIds()::contains)) return "In an excluded group";
        if (!c.consoleRoles().isEmpty() && !c.consoleRoles().contains(who.consoleRole())) return "Console role doesn't match";
        if (!c.employeeTypes().isEmpty() && !c.employeeTypes().contains(who.employeeType())) return "Employee type doesn't match";
        switch (c.apps()) {
            case "CONSOLE" -> { if (ctx.app() != null) return "Applies only to the Janus console"; }
            case "HIGH_SENSITIVITY" -> { if (ctx.app() == null || !"HIGH".equals(ctx.app().sensitivity())) return "App isn't high sensitivity"; }
            case "SELECTED" -> { if (ctx.app() == null || !c.appIds().contains(ctx.app().id())) return "App isn't selected"; }
            default -> { }
        }
        if ("UNTRUSTED".equals(c.locations()) && trustedLocation) return "Signing in from a trusted location";
        if (!c.riskLevels().isEmpty() && !c.riskLevels().contains(ctx.risk().name())) return "Sign-in risk is " + ctx.risk().name().toLowerCase();
        return null;
    }

    // ------------------------------------------------------------------ policies
    public List<Policy> policies() {
        return db.sql("SELECT id, name, description, state, conditions::text, grant_control FROM ca_policies ORDER BY created_at")
                .query((rs, i) -> new Policy(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3), rs.getString(4),
                        json.readValue(rs.getString(5), Conditions.class), rs.getString(6))).list();
    }

    public Policy policy(UUID id) {
        return policies().stream().filter(p -> p.id().equals(id)).findFirst().orElseThrow(() -> ApiException.notFound("Policy"));
    }

    @Transactional
    public Policy save(UUID id, String name, String description, String state, Conditions conditions, String grantControl, Actor actor) {
        if (name == null || name.isBlank()) throw ApiException.badRequest("NAME_REQUIRED", "A policy needs a name");
        if (!Set.of("ON", "REPORT_ONLY", "OFF").contains(state)) throw ApiException.badRequest("INVALID_STATE", "State must be ON, REPORT_ONLY or OFF");
        if (!Set.of("BLOCK", "REQUIRE_MFA").contains(grantControl)) throw ApiException.badRequest("INVALID_CONTROL", "Control must be BLOCK or REQUIRE_MFA");
        if (!APP_SCOPES.contains(conditions.apps())) throw ApiException.badRequest("INVALID_APPS", "Unknown application scope");
        if (!Set.of("ANY", "UNTRUSTED").contains(conditions.locations())) throw ApiException.badRequest("INVALID_LOCATIONS", "Locations must be ANY or UNTRUSTED");
        boolean blocksEveryone = "BLOCK".equals(grantControl) && "ON".equals(state) && conditions.includeGroups().isEmpty()
                && conditions.consoleRoles().isEmpty() && conditions.employeeTypes().isEmpty() && conditions.riskLevels().isEmpty()
                && "ANY".equals(conditions.locations()) && conditions.excludeGroups().isEmpty()
                && ("ALL".equals(conditions.apps()) || "CONSOLE".equals(conditions.apps()));
        if (blocksEveryone) {
            throw ApiException.unprocessable("LOCKOUT", "This policy would block every sign-in, including yours. Exclude a break-glass group or narrow it.");
        }
        String conds = json.writeValueAsString(conditions);
        boolean created = id == null;
        UUID pid = created ? UUID.randomUUID() : id;
        if (created) {
            db.sql("INSERT INTO ca_policies (id, name, description, state, conditions, grant_control) VALUES (?, ?, ?, ?, ?::jsonb, ?)")
                    .params(pid, name.strip(), description, state, conds, grantControl).update();
        } else {
            int n = db.sql("""
                    UPDATE ca_policies SET name = ?, description = ?, state = ?, conditions = ?::jsonb, grant_control = ?, updated_at = now()
                     WHERE id = ?
                    """).params(name.strip(), description, state, conds, grantControl, pid).update();
            if (n == 0) throw ApiException.notFound("Policy");
        }
        audit.record(actor, created ? "policy.created" : "policy.updated", "ca_policy", pid, name,
                Map.of("state", state, "control", grantControl, "conditions", conditions));
        return policy(pid);
    }

    @Transactional
    public void delete(UUID id, Actor actor) {
        Policy p = policy(id);
        db.sql("DELETE FROM ca_policies WHERE id = ?").param(id).update();
        audit.record(actor, "policy.deleted", "ca_policy", id, p.name());
    }

    // ------------------------------------------------------------------ named locations
    public List<Location> locations() {
        return db.sql("SELECT id, name, cidrs, trusted FROM named_locations ORDER BY name").query((rs, i) -> {
            Array arr = rs.getArray(3);
            return new Location(rs.getObject(1, UUID.class), rs.getString(2), Arrays.asList((String[]) arr.getArray()), rs.getBoolean(4));
        }).list();
    }

    @Transactional
    public Location saveLocation(UUID id, String name, List<String> cidrs, boolean trusted, Actor actor) {
        if (name == null || name.isBlank()) throw ApiException.badRequest("NAME_REQUIRED", "A location needs a name");
        if (cidrs == null || cidrs.isEmpty()) throw ApiException.badRequest("CIDRS_REQUIRED", "Add at least one IP range");
        for (String c : cidrs) {
            if (!Net.validCidr(c)) throw ApiException.badRequest("INVALID_CIDR", "\"" + c + "\" isn't an IP address or range like 203.0.113.0/24");
        }
        UUID lid = id == null ? UUID.randomUUID() : id;
        String[] arr = cidrs.stream().map(String::strip).toArray(String[]::new);
        if (id == null) {
            db.sql("INSERT INTO named_locations (id, name, cidrs, trusted) VALUES (?, ?, ?, ?)").params(lid, name.strip(), arr, trusted).update();
        } else {
            db.sql("UPDATE named_locations SET name = ?, cidrs = ?, trusted = ? WHERE id = ?").params(name.strip(), arr, trusted, lid).update();
        }
        audit.record(actor, id == null ? "location.created" : "location.updated", "location", lid, name, Map.of("cidrs", cidrs, "trusted", trusted));
        return locations().stream().filter(l -> l.id().equals(lid)).findFirst().orElseThrow();
    }

    @Transactional
    public void deleteLocation(UUID id, Actor actor) {
        db.sql("DELETE FROM named_locations WHERE id = ?").param(id).update();
        audit.record(actor, "location.deleted", "location", id, null);
    }
}
