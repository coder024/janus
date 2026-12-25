package io.janus.mail;

import io.janus.identity.Directory;
import io.janus.identity.Identity;
import io.janus.support.IntegrationTest;
import io.janus.support.TestMail;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

class EmailIT extends IntegrationTest {

    static String token(String email) {
        Matcher m = Pattern.compile("token=([A-Za-z0-9_-]+)").matcher(email);
        assertThat(m.find()).as(email).isTrue();
        return m.group(1);
    }

    @Test
    void joinersGetTheirActivationLinkByEmail() {
        String username = unique("rhea") + "@test.example";
        var joined = lifecycle.join(new Directory.Attributes(username, "Rhea Kapoor", "Rhea", "Kapoor", null, "Sales", "Account Executive",
                "Mumbai", "EMPLOYEE", null, null, null, null), "HR", TEST);
        assertThat(joined.emailed()).isTrue();
        String email = TestMail.lastTo(username);
        assertThat(email).startsWith("Set up your").contains("Hi Rhea").contains("/activate?token=");
        // Only after the transaction committed, and logged without the body.
        assertThat(db.sql("SELECT status FROM email_log WHERE to_address = ? AND template = 'ACTIVATION'").param(username).query(String.class).single())
                .isEqualTo("SENT");

        var r = browser().postJson("/api/session/activation", Map.of("token", token(email), "password", "a long enough passphrase"));
        assertThat(r.status()).as(r.body()).isEqualTo(200);
    }

    @Test
    void forgottenPasswordsAreResetByEmailAndEndOtherSessions() {
        Identity who = person("Engineering", null);
        var oldSession = signIn(who, null);

        var r = browser().postJson("/api/session/password-reset", Map.of("username", who.username()));
        assertThat(r.json().get("sent").asBoolean()).isTrue();
        // The same answer for an address with no account, and nothing is sent.
        int before = TestMail.SENT.size();
        assertThat(browser().postJson("/api/session/password-reset", Map.of("username", "nobody@test.example")).json().get("sent").asBoolean()).isTrue();
        assertThat(TestMail.SENT).hasSize(before);

        String email = TestMail.lastTo(who.username());
        assertThat(email).startsWith("Reset your").contains("expires in 1 hour");
        String token = token(email);
        assertProblem(browser().postJson("/api/session/password-reset/confirm", Map.of("token", token, "password", "short")), 400, "WEAK_PASSWORD");
        assertThat(browser().postJson("/api/session/password-reset/confirm", Map.of("token", token, "password", "a brand new passphrase")).status())
                .isEqualTo(200);
        assertProblem(browser().postJson("/api/session/password-reset/confirm", Map.of("token", token, "password", "another new passphrase")),
                400, "INVALID_LINK");

        assertThat(oldSession.get("/api/me/access").status()).isEqualTo(401);
        assertThat(browser().postJson("/api/session/login", Map.of("username", who.username(), "password", "a brand new passphrase")).status())
                .isEqualTo(200);
    }

    @Test
    void resetLinksAreLimitedToThreeAnHour() {
        Identity who = person("Engineering", null);
        for (int i = 0; i < 5; i++) browser().postJson("/api/session/password-reset", Map.of("username", who.username()));
        assertThat(db.sql("SELECT count(*) FROM email_log WHERE to_address = ? AND template = 'PASSWORD_RESET'").param(who.username())
                .query(Long.class).single()).isEqualTo(3);
    }
}
