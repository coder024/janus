package io.janus.oidc;

import io.janus.access.ConditionalAccess;
import io.janus.access.ConditionalAccess.Conditions;
import io.janus.identity.Identity;
import io.janus.support.Browser;
import io.janus.support.IntegrationTest;
import io.janus.support.Oidc;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The OpenID Connect provider end to end, driven the way a browser and a relying party would. */
class OidcFlowIT extends IntegrationTest {

    @Autowired ConditionalAccess ca;
    @Autowired SigningKeys keys;
    final List<UUID> policies = new ArrayList<>();

    @AfterEach
    void removePolicies() {
        policies.forEach(id -> ca.delete(id, TEST));
    }

    void policy(Conditions c, String state, String control) {
        policies.add(ca.save(null, unique("policy"), null, state, c, control, TEST).id());
    }

    static Map<String, Object> tokensAsMap(Browser.Res r) {
        Map<String, Object> m = new HashMap<>();
        r.json().properties().forEach(e -> m.put(e.getKey(), e.getValue().isNumber() ? e.getValue().asLong() : e.getValue().asString()));
        return m;
    }

    /** authorize -> /login -> password (-> code) -> back to the app with a code -> tokens. */
    Map<String, Object> signInToApp(Oidc oidc, Identity who, String mfaSecret) {
        Browser.Res r = oidc.authorize();
        assertThat(r.status()).isEqualTo(302);
        assertThat(r.location()).endsWith("/login");
        Browser.Res step = oidc.browser.postJson("/api/session/login", Map.of("username", who.username(), "password", PASSWORD));
        assertThat(step.status()).as(step.body()).isEqualTo(200);
        if ("MFA".equals(step.json().get("next").asString())) {
            step = oidc.browser.postJson("/api/session/mfa", Map.of("code", code(mfaSecret)));
        }
        assertThat(step.json().get("next").asString()).as(step.body()).isEqualTo("DONE");
        Browser.Res back = oidc.resume(step.json().get("redirect").asString());
        String code = Oidc.code(back);
        assertThat(code).as("redirect: " + back.location()).isNotNull();
        Browser.Res tokens = oidc.token(code);
        assertThat(tokens.status()).as(tokens.body()).isEqualTo(200);
        return tokensAsMap(tokens);
    }

    String basic(App app) {
        return "Basic " + Base64.getEncoder().encodeToString((app.clientId() + ":" + app.secret()).getBytes());
    }

    @Test
    void authorizationCodeWithPkceIssuesSignedTokensWithOnlyThisAppsRoles() {
        App app = app("NORMAL", "viewer", "editor");
        App other = app("NORMAL", "secret-role");
        Identity alice = person("Engineering", null);
        grant(alice, app.ent("editor"));
        grant(alice, other.ent("secret-role"));
        var group = directory.createGroup(unique("group"), null, "MANUAL", null, TEST);
        directory.addMember(group.id(), alice.id(), TEST);

        Oidc oidc = new Oidc(browser(), app.clientId(), app.secret());
        Map<String, Object> tokens = signInToApp(oidc, alice, null);

        Map<String, Object> id = oidc.verify((String) tokens.get("id_token"));
        assertThat(id.get("sub")).isEqualTo(alice.id().toString());
        assertThat(id.get("aud")).isEqualTo(List.of(app.clientId()));
        assertThat(id.get("nonce")).isEqualTo("n1");
        assertThat(id.get("roles")).isEqualTo(List.of("editor"));        // never another app's roles
        assertThat(id.get("groups").toString()).contains(group.name());
        assertThat(id.get("amr")).isEqualTo(List.of("pwd"));
        assertThat(id.get("auth_time")).isNotNull();

        Map<String, Object> access = oidc.verify((String) tokens.get("access_token"));
        assertThat(access.get("roles")).isEqualTo(List.of("editor"));
        Browser.Res userinfo = oidc.browser.get("/userinfo", "Authorization", "Bearer " + tokens.get("access_token"));
        assertThat(userinfo.json().get("email").asString()).isEqualTo(alice.username());
        // Issuing the token records use of the entitlement, which access reviews rely on.
        assertThat(grants.active(alice.id(), app.ent("editor")).orElseThrow().lastUsedAt()).isNotNull();
    }

    @Test
    void refreshTokensRotateAndAnOldOneIsRejected() {
        App app = app("NORMAL", "user");
        Identity bob = person("Sales", null);
        grant(bob, app.ent("user"));
        Oidc oidc = new Oidc(browser(), app.clientId(), app.secret());
        String first = (String) signInToApp(oidc, bob, null).get("refresh_token");
        assertThat(first).isNotNull();

        Browser.Res r1 = oidc.refresh(first);
        assertThat(r1.status()).isEqualTo(200);
        String second = r1.json().get("refresh_token").asString();
        assertThat(second).isNotEqualTo(first);
        assertThat(oidc.refresh(first).status()).isEqualTo(400);
        assertThat(oidc.refresh(second).status()).isEqualTo(200);
    }

    @Test
    void peopleNotAssignedToTheAppCannotSignInToIt() {
        App app = app("NORMAL", "user");
        Identity carol = person("Sales", null);
        Oidc oidc = new Oidc(browser(), app.clientId(), app.secret());
        oidc.authorize();
        assertProblem(oidc.browser.postJson("/api/session/login", Map.of("username", carol.username(), "password", PASSWORD)), 403, "NOT_ASSIGNED");

        // Being signed in to Janus already (single sign-on) doesn't get her in either.
        Browser b = signIn(carol, null);
        assertThat(new Oidc(b, app.clientId(), app.secret()).authorize().location()).contains("/signin/blocked?reason=not_assigned");
        assertThat(db.sql("SELECT count(*) FROM sign_in_events WHERE identity_id = ? AND result = 'NOT_ASSIGNED'").param(carol.id())
                .query(Long.class).single()).isEqualTo(2);
    }

    @Test
    void conditionalAccessStepsUpToMfaForHighSensitivityAppsWithinOneSession() {
        policy(new Conditions(null, null, null, null, "HIGH_SENSITIVITY", null, "ANY", null), "ON", "REQUIRE_MFA");
        App normal = app("NORMAL", "user");
        App payments = app("HIGH", "approver");
        Identity dan = person("Finance", null);
        String secret = enrollMfa(dan);
        grant(dan, normal.ent("user"));
        grant(dan, payments.ent("approver"));

        Browser b = browser();
        Oidc first = new Oidc(b, normal.clientId(), normal.secret());
        assertThat(first.verify((String) signInToApp(first, dan, secret).get("id_token")).get("amr")).isEqualTo(List.of("pwd"));

        // Same browser session, high-sensitivity app: a code is required before the app gets anything.
        Oidc high = new Oidc(b, payments.clientId(), payments.secret());
        assertThat(high.authorize().location()).endsWith("/login");
        assertThat(b.get("/api/session").json().get("pending").asString()).isEqualTo("MFA");
        assertProblem(b.postJson("/api/session/mfa", Map.of("code", "000000")), 401, "INVALID_CODE");
        Browser.Res ok = b.postJson("/api/session/mfa", Map.of("code", code(secret)));
        String code = Oidc.code(high.resume(ok.json().get("redirect").asString()));
        Map<String, Object> id = high.verify(high.token(code).json().get("id_token").asString());
        assertThat(id.get("amr")).isEqualTo(List.of("pwd", "otp", "mfa"));
    }

    @Test
    void anAuthenticatorCodeWorksOnlyOnce() {
        policy(new Conditions(null, null, null, null, "HIGH_SENSITIVITY", null, "ANY", null), "ON", "REQUIRE_MFA");
        App payments = app("HIGH", "approver");
        Identity erin = person("Finance", null);
        String secret = enrollMfa(erin);
        grant(erin, payments.ent("approver"));
        String c = code(secret);

        Browser one = browser();
        new Oidc(one, payments.clientId(), payments.secret()).authorize();
        one.postJson("/api/session/login", Map.of("username", erin.username(), "password", PASSWORD));
        assertThat(one.postJson("/api/session/mfa", Map.of("code", c)).status()).isEqualTo(200);

        Browser two = browser();
        new Oidc(two, payments.clientId(), payments.secret()).authorize();
        two.postJson("/api/session/login", Map.of("username", erin.username(), "password", PASSWORD));
        assertProblem(two.postJson("/api/session/mfa", Map.of("code", c)), 401, "INVALID_CODE");
    }

    @Test
    void peopleWithoutAnAuthenticatorEnrolWhenMfaIsFirstRequired() {
        var group = directory.createGroup(unique("mfa-group"), null, "MANUAL", null, TEST);
        policy(new Conditions(List.of(group.id()), null, null, null, "ALL", null, "ANY", null), "ON", "REQUIRE_MFA");
        App app = app("NORMAL", "user");
        Identity fay = person("Support", null);
        directory.addMember(group.id(), fay.id(), TEST);
        grant(fay, app.ent("user"));

        Oidc oidc = new Oidc(browser(), app.clientId(), app.secret());
        oidc.authorize();
        Browser.Res step = oidc.browser.postJson("/api/session/login", Map.of("username", fay.username(), "password", PASSWORD));
        assertThat(step.json().get("next").asString()).isEqualTo("MFA_ENROLL");
        String secret = oidc.browser.postJson("/api/session/mfa/enroll", null).json().get("secret").asString();
        Browser.Res done = oidc.browser.postJson("/api/session/mfa/enroll/verify", Map.of("code", code(secret)));
        assertThat(done.json().get("next").asString()).isEqualTo("DONE");
        assertThat(Oidc.code(oidc.resume(done.json().get("redirect").asString()))).isNotNull();
        assertThat(directory.get(fay.id()).mfaEnrolled()).isTrue();
    }

    @Test
    void blockPoliciesStopTheSignInAndReportOnlyPoliciesOnlyLog() {
        var contractors = directory.createGroup(unique("contractors"), null, "MANUAL", null, TEST);
        Conditions onlyThem = new Conditions(List.of(contractors.id()), null, null, null, "ALL", null, "ANY", null);
        App app = app("NORMAL", "user");
        Identity gus = person("Support", null);
        directory.addMember(contractors.id(), gus.id(), TEST);
        grant(gus, app.ent("user"));

        policy(onlyThem, "REPORT_ONLY", "BLOCK");
        Oidc oidc = new Oidc(browser(), app.clientId(), app.secret());
        oidc.authorize();
        String redirect = oidc.browser.postJson("/api/session/login", Map.of("username", gus.username(), "password", PASSWORD))
                .json().get("redirect").asString();
        assertThat(Oidc.code(oidc.resume(redirect))).isNotNull();
        String logged = db.sql("SELECT policies::text FROM sign_in_events WHERE identity_id = ? AND result = 'SUCCESS' ORDER BY id DESC LIMIT 1")
                .param(gus.id()).query(String.class).single();
        assertThat(logged).contains("REPORT_ONLY").contains("\"matched\": true").contains("\"enforced\": false");

        policy(onlyThem, "ON", "BLOCK");
        Oidc again = new Oidc(browser(), app.clientId(), app.secret());
        again.authorize();
        assertProblem(again.browser.postJson("/api/session/login", Map.of("username", gus.username(), "password", PASSWORD)), 403, "BLOCKED_BY_POLICY");
    }

    @Test
    void offboardingEndsSessionsAndTokensImmediately() {
        App app = app("NORMAL", "user");
        Identity hal = person("Sales", null);
        grant(hal, app.ent("user"));
        Oidc oidc = new Oidc(browser(), app.clientId(), app.secret());
        Map<String, Object> tokens = signInToApp(oidc, hal, null);
        assertThat(oidc.browser.get("/api/session").json().get("authenticated").asBoolean()).isTrue();

        lifecycle.leave(hal.id(), "test", TEST);

        assertThat(oidc.refresh((String) tokens.get("refresh_token")).status()).isEqualTo(400);
        assertThat(oidc.browser.get("/api/session").json().get("authenticated").asBoolean()).isFalse();
        Browser.Res introspect = oidc.browser.postForm("/oauth2/introspect", Map.of("token", (String) tokens.get("access_token")),
                "Authorization", basic(app));
        assertThat(introspect.json().get("active").asBoolean()).isFalse();
    }

    @Test
    void revokingAccessToOneAppRevokesThatAppsTokensOnly() {
        App a = app("NORMAL", "user");
        App b = app("NORMAL", "user");
        Identity ivy = person("Sales", null);
        var ga = grant(ivy, a.ent("user"));
        grant(ivy, b.ent("user"));
        Browser browser = browser();
        Oidc oa = new Oidc(browser, a.clientId(), a.secret());
        Map<String, Object> ta = signInToApp(oa, ivy, null);
        Oidc ob = new Oidc(browser, b.clientId(), b.secret());
        Map<String, Object> tb = tokensAsMap(ob.token(Oidc.code(ob.authorize())));   // single sign-on, no password

        grants.revoke(ga.id(), "test", TEST);

        assertThat(oa.refresh((String) ta.get("refresh_token")).status()).isEqualTo(400);
        assertThat(ob.refresh((String) tb.get("refresh_token")).status()).isEqualTo(200);
    }

    @Test
    void afterKeyRotationOldTokensVerifyUntilTheOldKeyIsRetired() {
        App app = app("NORMAL", "user");
        Identity jo = person("Sales", null);
        grant(jo, app.ent("user"));
        Oidc oidc = new Oidc(browser(), app.clientId(), app.secret());
        String before = (String) signInToApp(oidc, jo, null).get("id_token");

        keys.rotate(TEST);
        try {
            assertThat(oidc.verify(before).get("sub")).isEqualTo(jo.id().toString());
            Oidc again = new Oidc(browser(), app.clientId(), app.secret());
            String after = (String) signInToApp(again, jo, null).get("id_token");
            assertThat(after.split("\\.")[0]).isNotEqualTo(before.split("\\.")[0]);   // a different kid in the header
            keys.retirePrevious(TEST);
            assertThatThrownBy(() -> oidc.verify(before)).hasMessageContaining("not in the JWKS");
            assertThat(again.verify(after).get("sub")).isEqualTo(jo.id().toString());
        } finally {
            keys.invalidate();
        }
    }

    @Test
    void discoveryDocumentDescribesTheProvider() {
        var d = browser().get("/.well-known/openid-configuration").json();
        assertThat(d.get("issuer").asString()).isEqualTo("http://localhost:8080");
        assertThat(d.get("code_challenge_methods_supported").toString()).contains("S256");
        assertThat(d.get("jwks_uri").asString()).endsWith("/oauth2/jwks");
    }
}
