package io.janus.federation;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.janus.identity.Identity;
import io.janus.support.Browser;
import io.janus.support.IntegrationTest;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.UnaryOperator;

import static org.assertj.core.api.Assertions.assertThat;

/** Signing in with an upstream OpenID provider, against a fake provider with its own keys. */
class FederationIT extends IntegrationTest {

    static HttpServer op;
    static RSAKey key;
    static String issuer;
    /** code -> (challenge, nonce) as the provider saw them at /authorize. */
    static final Map<String, String[]> codes = new ConcurrentHashMap<>();
    /** How the next ID token's claims are built; tests change this. */
    static volatile UnaryOperator<JWTClaimsSet.Builder> claims = UnaryOperator.identity();
    static volatile String nextEmail;

    @Autowired Federation federation;

    @BeforeAll
    static void startProvider() throws Exception {
        key = new RSAKeyGenerator(2048).keyID("upstream-1").generate();
        op = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        issuer = "http://127.0.0.1:" + op.getAddress().getPort();
        op.createContext("/.well-known/openid-configuration", x -> send(x, 200, """
                {"issuer":"%s","authorization_endpoint":"%s/authorize","token_endpoint":"%s/token","jwks_uri":"%s/jwks"}
                """.formatted(issuer, issuer, issuer, issuer)));
        op.createContext("/jwks", x -> send(x, 200, new JWKSet(key.toPublicJWK()).toString()));
        op.createContext("/token", FederationIT::token);
        op.start();
    }

    @AfterAll
    static void stopProvider() {
        op.stop(0);
    }

    static void token(HttpExchange x) {
        try {
            Map<String, String> form = form(new String(x.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            String[] saw = codes.remove(form.get("code"));
            String hash = Base64.getUrlEncoder().withoutPadding().encodeToString(
                    MessageDigest.getInstance("SHA-256").digest(form.get("code_verifier").getBytes(StandardCharsets.US_ASCII)));
            if (saw == null || !hash.equals(saw[0]) || !"upstream-secret".equals(form.get("client_secret"))) {
                send(x, 400, "{\"error\":\"invalid_grant\"}");
                return;
            }
            JWTClaimsSet.Builder c = new JWTClaimsSet.Builder().issuer(issuer).audience("janus-client").subject(UUID.randomUUID().toString())
                    .issueTime(new Date()).expirationTime(new Date(System.currentTimeMillis() + 300_000)).claim("nonce", saw[1])
                    .claim("email", nextEmail).claim("email_verified", true);
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID()).build(), claims.apply(c).build());
            jwt.sign(new RSASSASigner(key));
            send(x, 200, "{\"id_token\":\"" + jwt.serialize() + "\",\"token_type\":\"Bearer\",\"access_token\":\"x\"}");
        } catch (Exception e) {
            send(x, 500, "{}");
        }
    }

    static void send(HttpExchange x, int status, String body) {
        try {
            byte[] b = body.getBytes(StandardCharsets.UTF_8);
            x.getResponseHeaders().add("Content-Type", "application/json");
            x.sendResponseHeaders(status, b.length);
            x.getResponseBody().write(b);
            x.close();
        } catch (Exception ignored) {
        }
    }

    static Map<String, String> form(String q) {
        Map<String, String> m = new HashMap<>();
        for (String p : q.split("&")) {
            int i = p.indexOf('=');
            if (i > 0) m.put(URLDecoder.decode(p.substring(0, i), StandardCharsets.UTF_8), URLDecoder.decode(p.substring(i + 1), StandardCharsets.UTF_8));
        }
        return m;
    }

    Federation.Provider provider(List<String> domains, boolean trustMfa) {
        return federation.save(null, unique("Upstream"), "OIDC", issuer, "janus-client", "upstream-secret", domains, trustMfa, true, TEST);
    }

    /** Runs the browser through start -> provider -> callback and returns the final redirect. */
    String signInVia(Browser b, Federation.Provider p, String email) {
        nextEmail = email;
        var start = b.get("/federation/" + p.id() + "/start");
        assertThat(start.status()).isEqualTo(302);
        URI authorize = URI.create(start.location());
        assertThat(authorize.toString()).startsWith(issuer + "/authorize");
        Map<String, String> q = form(authorize.getRawQuery());
        assertThat(q.get("code_challenge_method")).isEqualTo("S256");
        assertThat(q.get("redirect_uri")).endsWith("/federation/callback");
        String code = UUID.randomUUID().toString();
        codes.put(code, new String[]{q.get("code_challenge"), q.get("nonce")});
        var back = b.get("/federation/callback?code=" + code + "&state=" + q.get("state"));
        assertThat(back.status()).isEqualTo(302);
        return URLDecoder.decode(back.location(), StandardCharsets.UTF_8);
    }

    @Test
    void peopleSignInWithTheUpstreamProviderAndOnlyIfTheyHaveAnAccountHere() {
        Federation.Provider p = provider(List.of("test.example"), false);
        Identity who = person("Engineering", null);

        Browser b = browser();
        assertThat(signInVia(b, p, who.username())).isEqualTo("/");
        assertThat(b.get("/api/session").json().get("me").get("username").asString()).isEqualTo(who.username());
        assertThat(db.sql("SELECT method FROM sign_in_events WHERE identity_id = ? ORDER BY id DESC LIMIT 1").param(who.id()).query(String.class).single())
                .isEqualTo("FEDERATED");

        // No account here: no account is created.
        assertThat(signInVia(browser(), p, "stranger@test.example")).startsWith("/login?error=There's no");
        // Outside the allowed domains.
        assertThat(signInVia(browser(), p, "someone@elsewhere.example")).contains("isn't in a domain allowed");
        // A suspended account.
        directory.setStatus(who.id(), "SUSPENDED", TEST, "test");
        assertThat(signInVia(browser(), p, who.username())).startsWith("/login?error=This account can't sign in");
    }

    @Test
    void forgedReplayedOrUnverifiedTokensAreRejected() throws Exception {
        Federation.Provider p = provider(List.of(), false);
        Identity who = person("Engineering", null);
        try {
            claims = c -> c.claim("email_verified", false);
            assertThat(signInVia(browser(), p, who.username())).contains("didn't confirm this account's email");

            claims = c -> c.claim("nonce", "someone-elses-nonce");
            assertThat(signInVia(browser(), p, who.username())).contains("didn't pass verification");

            claims = c -> c.audience("another-app");
            assertThat(signInVia(browser(), p, who.username())).contains("didn't pass verification");

            RSAKey stranger = new RSAKeyGenerator(2048).keyID("upstream-1").generate();
            RSAKey real = key;
            key = stranger;
            try {
                claims = UnaryOperator.identity();
                assertThat(signInVia(browser(), p, who.username())).contains("didn't pass verification");
            } finally {
                key = real;
            }
        } finally {
            claims = UnaryOperator.identity();
        }

        // A callback that doesn't match the browser's own sign-in (login CSRF).
        Browser b = browser();
        b.get("/federation/" + p.id() + "/start");
        var r = b.get("/federation/callback?code=abc&state=not-the-state");
        assertThat(URLDecoder.decode(r.location(), StandardCharsets.UTF_8)).contains("took too long or came from another browser");
    }

    @Test
    void theProvidersMfaCountsOnlyWhenTrusted() {
        Identity admin = admin(); // administrators need MFA (default policy) and this one has no authenticator here
        try {
            claims = c -> c.claim("amr", List.of("pwd", "mfa"));
            Federation.Provider untrusted = provider(List.of(), false);
            Browser b = browser();
            assertThat(signInVia(b, untrusted, admin.username())).isEqualTo("/login");
            assertThat(b.get("/api/session").json().get("pending").asString()).isEqualTo("MFA_ENROLL");

            Federation.Provider trusted = provider(List.of(), true);
            assertThat(signInVia(browser(), trusted, admin.username())).isEqualTo("/");
        } finally {
            claims = UnaryOperator.identity();
        }
    }

    @Test
    void microsoftProvidersMustNameOneTenant() {
        var e = org.assertj.core.api.Assertions.catchThrowableOfType(io.janus.common.ApiException.class, () ->
                federation.save(null, "Microsoft", "MICROSOFT", "https://login.microsoftonline.com/common/v2.0", "id", "secret", List.of(), true, true, TEST));
        assertThat(e.code()).isEqualTo("TENANT_REQUIRED");
        var ok = federation.save(null, unique("Microsoft"), "MICROSOFT", "https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0",
                "id", "secret", List.of(), true, true, TEST);
        assertThat(ok.issuer()).endsWith("/v2.0");
        assertThat(db.sql("SELECT client_secret FROM identity_providers WHERE id = ?").param(ok.id()).query(String.class).single()).startsWith("v1:");
    }
}
