package io.janus.passkey;

import io.janus.identity.Identity;
import io.janus.support.Browser;
import io.janus.support.FakeAuthenticator;
import io.janus.support.IntegrationTest;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class PasskeyIT extends IntegrationTest {

    static final String ORIGIN = "http://localhost:8080";

    /** Registers a passkey for someone signed in to the console. */
    FakeAuthenticator register(Browser b) {
        JsonNode o = b.postJson("/api/me/passkeys/options", null).json();
        assertThat(o.get("rp").get("id").asString()).isEqualTo("localhost");
        assertThat(o.get("authenticatorSelection").get("userVerification").asString()).isEqualTo("required");
        FakeAuthenticator key = new FakeAuthenticator(ORIGIN);
        var r = b.postJson("/api/me/passkeys", Map.of("name", "MacBook Touch ID",
                "credential", key.create(o.get("challenge").asString(), "localhost", o.get("user").get("id").asString())));
        assertThat(r.status()).as(r.body()).isEqualTo(200);
        assertThat(r.json().get("name").asString()).isEqualTo("MacBook Touch ID");
        return key;
    }

    Browser.Res usePasskey(Browser b, FakeAuthenticator key) {
        JsonNode o = b.postJson("/api/session/passkey/options", null).json();
        return b.postJson("/api/session/passkey", Map.of("credential", key.get(o.get("challenge").asString(), "localhost")));
    }

    @Test
    void aPasskeyAloneSignsInAndCountsAsMfa() {
        Identity who = person("Engineering", null);
        FakeAuthenticator key = register(signIn(who, null));
        directory.setConsoleRole(who.id(), "ADMIN", TEST); // administrators must use MFA (default policy)

        Browser fresh = browser();
        var r = usePasskey(fresh, key);
        assertThat(r.status()).as(r.body()).isEqualTo(200);
        assertThat(r.json().get("next").asString()).isEqualTo("DONE");
        assertThat(fresh.get("/api/session").json().get("authenticated").asBoolean()).isTrue();
        assertThat(db.sql("SELECT method FROM sign_in_events WHERE identity_id = ? ORDER BY id DESC LIMIT 1").param(who.id()).query(String.class).single())
                .isEqualTo("PASSKEY");

        // With a password, the same administrator is asked for a second factor, and the passkey can be it.
        Browser pw = browser();
        r = pw.postJson("/api/session/login", Map.of("username", who.username(), "password", PASSWORD));
        assertThat(r.json().get("next").asString()).isEqualTo("MFA");
        assertThat(pw.get("/api/session").json().get("mfaMethods").toString()).contains("PASSKEY");
        r = usePasskey(pw, key);
        assertThat(r.json().get("next").asString()).as(r.body()).isEqualTo("DONE");
    }

    @Test
    void replayedClonedOrForeignPasskeysAreRejected() {
        Identity who = person("Engineering", null);
        FakeAuthenticator key = register(signIn(who, null));

        // A challenge works once.
        Browser b = browser();
        JsonNode o = b.postJson("/api/session/passkey/options", null).json();
        Map<String, Object> response = key.get(o.get("challenge").asString(), "localhost");
        assertThat(b.postJson("/api/session/passkey", Map.of("credential", response)).status()).isEqualTo(200);
        assertProblem(browser().postJson("/api/session/passkey", Map.of("credential", response)), 400, "NO_CHALLENGE");

        // A counter that goes backwards means the key was copied.
        key.counter = 0;
        assertProblem(usePasskey(browser(), key), 401, "PASSKEY_REJECTED");

        // A response made for another website.
        key.counter = 100;
        key.origin = "https://janus.evil.example";
        assertProblem(usePasskey(browser(), key), 401, "PASSKEY_REJECTED");
    }

    @Test
    void disabledPeopleCantUseTheirPasskeysAndRemovedPasskeysStopWorking() {
        Identity who = person("Engineering", null);
        Browser console = signIn(who, null);
        FakeAuthenticator key = register(console);
        assertThat(console.get("/api/me/passkeys").json().size()).isEqualTo(1);

        directory.setStatus(who.id(), "SUSPENDED", TEST, "test");
        assertProblem(usePasskey(browser(), key), 403, "ACCOUNT_DISABLED");
        directory.setStatus(who.id(), "ACTIVE", TEST, "test");

        Identity a = admin();
        Browser admin = signIn(a, enrollMfa(a));
        var r = admin.write("DELETE", "/api/admin/identities/" + who.id() + "/passkeys/" + key.id(), null);
        assertThat(r.status()).as(r.body()).isEqualTo(200);
        assertProblem(usePasskey(browser(), key), 401, "PASSKEY_REJECTED");
    }

}
