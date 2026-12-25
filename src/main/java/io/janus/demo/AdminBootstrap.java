package io.janus.demo;

import io.janus.access.ConditionalAccess;
import io.janus.access.ConditionalAccess.Conditions;
import io.janus.common.Audit.Actor;
import io.janus.common.JanusProperties;
import io.janus.identity.Directory;
import io.janus.identity.Directory.Attributes;
import io.janus.oidc.SigningKeys;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

import java.util.List;

/** Creates the signing key, safe default policies on a new install, and the first administrator if configured. Safe on every start. */
@Component
@Order(1)
public class AdminBootstrap implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(AdminBootstrap.class);

    private final JanusProperties props;
    private final Directory directory;
    private final SigningKeys keys;
    private final ConditionalAccess ca;
    private final JdbcClient db;

    public AdminBootstrap(JanusProperties props, Directory directory, SigningKeys keys, ConditionalAccess ca, JdbcClient db) {
        this.props = props;
        this.directory = directory;
        this.keys = keys;
        this.ca = ca;
        this.db = db;
    }

    @Override
    public void run(ApplicationArguments args) {
        keys.ensureKey();
        if (!props.demoSeed()) defaultPolicies();
        var admin = props.admin();
        if (admin == null || admin.username() == null || admin.username().isBlank() || admin.password() == null || admin.password().isBlank()) {
            return;
        }
        if (directory.findByUsername(admin.username()).isPresent()) return;
        Actor actor = Actor.of("bootstrap");
        var created = directory.create(new Attributes(admin.username(), admin.name(), null, null, null, "IT", "Janus administrator",
                null, "EMPLOYEE", null, null, null, null), "ACTIVE", "MANUAL", actor);
        directory.setPassword(created.id(), admin.password(), actor);
        directory.setConsoleRole(created.id(), "ADMIN", actor);
        directory.groups().stream().filter(g -> g.name().equals(BREAK_GLASS)).findFirst()
                .ifPresent(g -> directory.addMember(g.id(), created.id(), actor));
        log.info("Created administrator {}", admin.username());
    }

    static final String BREAK_GLASS = "Break-glass accounts";

    /**
     * A new installation starts safe: administrators need MFA, and sign-ins during password guessing or
     * spraying are blocked - except for the break-glass group, so a policy mistake can't lock everyone out.
     * Runs only on an empty installation; after that, policies are yours to change.
     */
    void defaultPolicies() {
        boolean fresh = db.sql("SELECT NOT EXISTS (SELECT 1 FROM ca_policies) AND NOT EXISTS (SELECT 1 FROM applications WHERE id <> '00000000-0000-4000-8000-00000000050c')")
                .query(Boolean.class).single();
        if (!fresh) return;
        Actor actor = Actor.of("bootstrap");
        var breakGlass = directory.groups().stream().filter(g -> g.name().equals(BREAK_GLASS)).findFirst()
                .orElseGet(() -> directory.createGroup(BREAK_GLASS, "Emergency administrators, excluded from blocking policies", "MANUAL", null, actor));
        ca.save(null, "Require MFA for administrators", "Anyone with the administrator console role", "ON",
                new Conditions(null, null, List.of("ADMIN"), null, "CONSOLE", null, "ANY", null), "REQUIRE_MFA", actor);
        ca.save(null, "Block high-risk sign-ins", "Password guessing or spraying in progress", "ON",
                new Conditions(null, List.of(breakGlass.id()), null, null, "ALL", null, "ANY", List.of("HIGH")), "BLOCK", actor);
    }
}
