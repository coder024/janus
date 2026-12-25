package io.janus.support;

import io.janus.auth.Totp;
import io.janus.catalog.Catalog;
import io.janus.catalog.Grants;
import io.janus.common.Audit.Actor;
import io.janus.identity.Directory;
import io.janus.identity.Identity;
import io.janus.lifecycle.Lifecycle;
import io.janus.oidc.Clients;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Boots Janus on a random port against a real Postgres: Testcontainers by default, or the
 * database in JANUS_TEST_DB_URL. Every test builds its own people and apps with unique names,
 * so tests don't depend on each other or on order.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@org.springframework.context.annotation.Import(TestMail.class)
public abstract class IntegrationTest {

    public static final String PASSWORD = "integration-test-password";
    public static final Actor TEST = Actor.of("test");
    private static PostgreSQLContainer postgres;

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        String url = System.getenv("JANUS_TEST_DB_URL");
        if (url != null) {
            r.add("spring.datasource.url", () -> url);
            r.add("spring.datasource.username", () -> System.getenv().getOrDefault("JANUS_TEST_DB_USER", "janus"));
            r.add("spring.datasource.password", () -> System.getenv().getOrDefault("JANUS_TEST_DB_PASSWORD", "janus"));
        } else {
            synchronized (IntegrationTest.class) {
                if (postgres == null) {
                    postgres = new PostgreSQLContainer("postgres:16-alpine");
                    postgres.start();
                }
            }
            r.add("spring.datasource.url", postgres::getJdbcUrl);
            r.add("spring.datasource.username", postgres::getUsername);
            r.add("spring.datasource.password", postgres::getPassword);
        }
        r.add("janus.jobs-enabled", () -> "false");
        r.add("janus.demo-seed", () -> "false");
        r.add("janus.provisioning.allow-http", () -> "true");
        r.add("janus.security.geo-header", () -> "X-Test-Country");
        r.add("spring.datasource.hikari.maximum-pool-size", () -> "5");
    }

    @LocalServerPort
    protected int port;
    @Autowired protected Directory directory;
    @Autowired protected Lifecycle lifecycle;
    @Autowired protected Catalog catalog;
    @Autowired protected Grants grants;
    @Autowired protected Clients clients;
    @Autowired protected JdbcClient db;

    protected Browser browser() {
        return new Browser(port);
    }

    protected static String unique(String prefix) {
        return prefix + "-" + UUID.randomUUID().toString().substring(0, 8);
    }

    /** An active person with a password and, optionally, a manager and attributes. */
    protected Identity person(String department, UUID managerId) {
        String name = unique("p");
        Identity i = directory.create(new Directory.Attributes(name + "@test.example", null, "Test", name, null, department, "Engineer",
                "Pune", "EMPLOYEE", managerId, null, null, null), "ACTIVE", "MANUAL", TEST);
        directory.setPassword(i.id(), PASSWORD, TEST);
        return directory.get(i.id());
    }

    protected Identity admin() {
        Identity i = person("IT", null);
        directory.setConsoleRole(i.id(), "ADMIN", TEST);
        return directory.get(i.id());
    }

    /** Enrols TOTP and returns the secret, so tests can produce valid codes. */
    protected String enrollMfa(Identity i) {
        String secret = Totp.newSecret();
        db.sql("UPDATE identities SET mfa_secret = ?, mfa_enrolled_at = now() WHERE id = ?")
                .params(crypto.encrypt(secret), i.id()).update();
        return secret;
    }

    @Autowired protected io.janus.common.Crypto crypto;

    protected static String code(String secret) {
        return Totp.code(secret, Totp.step(Instant.now().getEpochSecond()));
    }

    protected static String nextCode(String secret) {
        return Totp.code(secret, Totp.step(Instant.now().getEpochSecond()) + 1);
    }

    public record App(Catalog.Application app, Map<String, Catalog.Entitlement> ents, String clientId, String secret) {
        public UUID id() { return app.id(); }
        public UUID ent(String value) { return ents.get(value).id(); }
    }

    /** An application with entitlements and a confidential OIDC client. */
    protected App app(String sensitivity, String... values) {
        Catalog.Application a = catalog.createApp(unique("app"), null, null, null, sensitivity, TEST);
        Map<String, Catalog.Entitlement> ents = new java.util.LinkedHashMap<>();
        for (String v : values) ents.put(v, catalog.createEntitlement(a.id(), v, v, null, "LOW", true, "MANAGER", null, TEST));
        Clients.Created c = clients.register(a.id(), true, List.of("http://localhost:9999/callback"), null, TEST);
        return new App(catalog.app(a.id()), ents, c.client().clientId(), c.clientSecret());
    }

    protected Grants.Grant grant(Identity who, UUID entitlementId) {
        return grants.grant(who.id(), entitlementId, Grants.GrantOptions.manual(), TEST);
    }

    protected static void assertProblem(Browser.Res r, int status, String code) {
        assertThat(r.status()).as(r.body()).isEqualTo(status);
        assertThat(r.json().get("code").asString()).isEqualTo(code);
    }

    /** Signs in to the console (no app) with password, entering a TOTP code if asked. */
    protected Browser signIn(Identity who, String mfaSecret) {
        Browser b = browser();
        Browser.Res r = b.postJson("/api/session/login", Map.of("username", who.username(), "password", PASSWORD));
        assertThat(r.status()).as(r.body()).isEqualTo(200);
        if ("MFA".equals(r.json().get("next").asString())) {
            r = b.postJson("/api/session/mfa", Map.of("code", code(mfaSecret)));
            assertThat(r.status()).as(r.body()).isEqualTo(200);
        }
        assertThat(r.json().get("next").asString()).isEqualTo("DONE");
        return b;
    }
}
