package io.janus.auth;

import io.janus.identity.Identity;
import io.janus.support.Browser;
import io.janus.support.IntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataAccessException;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ConsoleSecurityIT extends IntegrationTest {

    @Test
    void writesWithoutTheCsrfTokenAreRejected() throws Exception {
        Identity p = person("Eng", null);
        HttpResponse<String> r = HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/session/login"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"" + p.username() + "\",\"password\":\"" + PASSWORD + "\"}")).build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(r.statusCode()).isEqualTo(403);
    }

    @Test
    void wrongPasswordsLookTheSameAsUnknownUsersAndLockOutAfterFive() {
        Identity p = person("Eng", null);
        Browser b = browser();
        assertProblem(b.postJson("/api/session/login", Map.of("username", "nobody@test.example", "password", "whatever-password")), 401, "INVALID_CREDENTIALS");
        for (int i = 0; i < 5; i++) {
            assertProblem(b.postJson("/api/session/login", Map.of("username", p.username(), "password", "wrong-password-" + i)), 401, "INVALID_CREDENTIALS");
        }
        assertProblem(b.postJson("/api/session/login", Map.of("username", p.username(), "password", PASSWORD)), 429, "LOCKED_OUT");
    }

    @Test
    void consoleRolesLimitTheAdminApi() {
        Identity user = person("Eng", null);
        Browser b = signIn(user, null);
        assertThat(b.get("/api/me").status()).isEqualTo(200);
        assertThat(b.get("/api/admin/overview").status()).isEqualTo(403);

        Identity auditor = person("Audit", null);
        directory.setConsoleRole(auditor.id(), "AUDITOR", TEST);
        Browser a = signIn(auditor, null);
        assertThat(a.get("/api/admin/identities").status()).isEqualTo(200);
        assertThat(a.postJson("/api/admin/groups", Map.of("name", unique("g"))).status()).isEqualTo(403);
        assertThat(browser().get("/api/me").status()).isEqualTo(401);
    }

    @Test
    void changingSomeonesRoleEndsTheirSessions() {
        Identity p = person("Eng", null);
        Browser b = signIn(p, null);
        directory.setConsoleRole(p.id(), "AUDITOR", TEST);
        assertThat(b.get("/api/me").status()).isEqualTo(401);
    }

    @Test
    void aNewInstallationRequiresMfaForAdministrators() {
        Identity admin = admin();
        Browser first = browser();
        Browser.Res step = first.postJson("/api/session/login", Map.of("username", admin.username(), "password", PASSWORD));
        assertThat(step.json().get("next").asString()).isEqualTo("MFA_ENROLL");
        assertThat(first.get("/api/admin/overview").status()).isEqualTo(401);    // no session until the second factor

        String secret = enrollMfa(admin);
        assertThat(signIn(admin, secret).get("/api/admin/overview").status()).isEqualTo(200);
    }

    @Test
    void activationLinksWorkOnceAndRejectWeakPasswords() {
        var joined = lifecycle.join(new io.janus.identity.Directory.Attributes(unique("new") + "@test.example", "New Person", null, null,
                null, "Eng", null, null, "EMPLOYEE", null, null, null, null), "MANUAL", TEST);
        String token = joined.activationLink().substring(joined.activationLink().indexOf("token=") + 6);
        Browser b = browser();
        assertThat(b.get("/api/session/activation?token=" + token).json().get("username").asString()).isEqualTo(joined.identity().username());
        assertProblem(b.postJson("/api/session/activation", Map.of("token", token, "password", "short")), 400, "WEAK_PASSWORD");
        assertThat(b.postJson("/api/session/activation", Map.of("token", token, "password", "a long and memorable sentence")).status()).isEqualTo(200);
        assertProblem(b.postJson("/api/session/activation", Map.of("token", token, "password", "another long sentence here")), 400, "INVALID_LINK");
        assertThat(directory.checkPassword(joined.identity().id(), "a long and memorable sentence")).isTrue();
    }

    @Test
    void theAuditTrailCannotBeEditedOrDeleted() {
        admin();
        assertThatThrownBy(() -> db.sql("UPDATE audit_events SET actor = 'someone else'").update())
                .isInstanceOf(DataAccessException.class).hasMessageContaining("append-only");
        assertThatThrownBy(() -> db.sql("DELETE FROM audit_events").update()).hasMessageContaining("append-only");
    }

    @Test
    void securityHeadersAreSet() {
        Browser.Res r = browser().get("/api/session");
        assertThat(r.raw().headers().firstValue("Content-Security-Policy").orElse("")).contains("frame-ancestors 'none'");
        assertThat(r.raw().headers().firstValue("X-Content-Type-Options")).contains("nosniff");
    }
}
