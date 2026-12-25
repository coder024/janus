package io.janus.scim;

import com.sun.net.httpserver.HttpServer;
import io.janus.identity.Identity;
import io.janus.support.IntegrationTest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

/** Outbound provisioning against a small fake SCIM application that records what it receives. */
class ProvisionerIT extends IntegrationTest {

    @Autowired Provisioner provisioner;
    static final JsonMapper JSON = JsonMapper.builder().build();
    HttpServer server;
    final Map<String, JsonNode> users = new ConcurrentHashMap<>();
    final List<String> calls = new CopyOnWriteArrayList<>();
    final AtomicInteger failNext = new AtomicInteger();
    String base;

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/scim/v2/Users", ex -> {
            String method = ex.getRequestMethod(), path = ex.getRequestURI().getPath(), query = ex.getRequestURI().getRawQuery();
            String auth = ex.getRequestHeaders().getFirst("Authorization");
            calls.add(method + " " + path);
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            int status = 200;
            String out = "{}";
            if (!"Bearer app-token".equals(auth)) status = 401;
            else if (failNext.getAndUpdate(n -> Math.max(0, n - 1)) > 0) status = 503;
            else if ("GET".equals(method)) {
                String want = java.net.URLDecoder.decode(query, StandardCharsets.UTF_8).replaceAll(".*\"(.*)\".*", "$1");
                var hit = users.entrySet().stream().filter(e -> e.getValue().get("userName").asString().equals(want)).findFirst();
                out = "{\"totalResults\":" + (hit.isPresent() ? 1 : 0) + ",\"Resources\":[" + hit.map(h -> "{\"id\":\"" + h.getKey() + "\"}").orElse("") + "]}";
            } else if ("POST".equals(method)) {
                String id = "u" + users.size();
                users.put(id, JSON.readTree(body));
                status = 201;
                out = "{\"id\":\"" + id + "\"}";
            } else if ("PUT".equals(method)) {
                users.put(path.substring(path.lastIndexOf('/') + 1), JSON.readTree(body));
            } else if ("PATCH".equals(method)) {
                String id = path.substring(path.lastIndexOf('/') + 1);
                var u = (tools.jackson.databind.node.ObjectNode) users.get(id);
                if (body.contains("\"active\"")) u.put("active", false);
            }
            byte[] b = out.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(status, b.length);
            ex.getResponseBody().write(b);
            ex.close();
        });
        server.start();
        base = "http://127.0.0.1:" + server.getAddress().getPort() + "/scim/v2";
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    void drain() {
        db.sql("UPDATE provisioning_jobs SET next_attempt_at = now() WHERE status = 'PENDING'").update();
        provisioner.runOnce();
    }

    @Test
    void grantingAccessCreatesTheAccountAndRevokingTheLastAccessDeactivatesIt() {
        App app = app("NORMAL", "agent", "lead");
        catalog.configureProvisioning(app.id(), base, "app-token", true, true, TEST);
        Identity p = person("Support", null);

        var g1 = grant(p, app.ent("agent"));
        drain();
        assertThat(users).hasSize(1);
        JsonNode created = users.values().iterator().next();
        assertThat(created.get("userName").asString()).isEqualTo(p.username());
        assertThat(created.get("roles").get(0).get("value").asString()).isEqualTo("agent");

        var g2 = grant(p, app.ent("lead"));
        drain();
        assertThat(calls).anyMatch(c -> c.startsWith("PUT /scim/v2/Users/u0"));
        assertThat(users.get("u0").get("roles").toString()).contains("agent").contains("lead");

        grants.revoke(g1.id(), "test", TEST);
        grants.revoke(g2.id(), "test", TEST);
        drain();
        assertThat(users.get("u0").get("active").asBoolean()).isFalse();
        assertThat(db.sql("SELECT active FROM app_accounts WHERE app_id = ? AND identity_id = ?").params(app.id(), p.id())
                .query(Boolean.class).single()).isFalse();
    }

    @Test
    void anExistingAccountIsAdoptedNotDuplicated() {
        App app = app("NORMAL", "agent");
        catalog.configureProvisioning(app.id(), base, "app-token", true, true, TEST);
        Identity p = person("Support", null);
        users.put("pre-existing", JSON.readTree("{\"userName\":\"" + p.username() + "\"}"));
        grant(p, app.ent("agent"));
        drain();
        assertThat(users).hasSize(1);
        assertThat(db.sql("SELECT remote_id FROM app_accounts WHERE identity_id = ?").param(p.id()).query(String.class).single()).isEqualTo("pre-existing");
    }

    @Test
    void outagesAreRetriedAndBadCredentialsFailAtOnce() {
        App app = app("NORMAL", "agent");
        catalog.configureProvisioning(app.id(), base, "app-token", true, true, TEST);
        Identity p = person("Support", null);
        failNext.set(1);
        grant(p, app.ent("agent"));
        drain();
        String status = db.sql("SELECT status FROM provisioning_jobs WHERE identity_id = ? ORDER BY id DESC LIMIT 1").param(p.id()).query(String.class).single();
        assertThat(status).isEqualTo("PENDING");
        drain();
        assertThat(users).hasSize(1);

        App wrong = app("NORMAL", "agent");
        catalog.configureProvisioning(wrong.id(), base, "wrong-token", true, true, TEST);
        grant(p, wrong.ent("agent"));
        drain();
        var job = db.sql("SELECT status, last_error FROM provisioning_jobs WHERE app_id = ?").param(wrong.id())
                .query((rs, i) -> new String[]{rs.getString(1), rs.getString(2)}).single();
        assertThat(job[0]).isEqualTo("FAILED");
        assertThat(job[1]).contains("401");
    }

    @Test
    void scimTokensAreStoredEncrypted() {
        App app = app("NORMAL", "agent");
        catalog.configureProvisioning(app.id(), base, "app-token", true, true, TEST);
        String stored = db.sql("SELECT scim_token FROM applications WHERE id = ?").param(app.id()).query(String.class).single();
        assertThat(stored).startsWith("v1:").doesNotContain("app-token");
    }
}
