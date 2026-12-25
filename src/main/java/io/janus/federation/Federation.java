package io.janus.federation;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import io.janus.common.ApiException;
import io.janus.common.Audit;
import io.janus.common.Audit.Actor;
import io.janus.common.Crypto;
import io.janus.common.JanusProperties;
import io.janus.identity.Directory;
import io.janus.identity.Identity;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.io.Serializable;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * "Sign in with Microsoft / Google": Janus as an OpenID Connect relying party of an upstream provider.
 *
 * The upstream sign-in proves who someone is; Janus still decides what they get. The account must
 * already exist in Janus (from HR or SCIM) and be active - there's no creation on first sign-in - and
 * every Janus check still runs afterwards (assignment, Conditional Access, MFA).
 *
 * Which claim identifies the person matters. Microsoft Entra ID: preferred_username from one named tenant
 * (never `email`, which tenant users can set to anything). Google and others: `email`, and only when
 * `email_verified` is true. The ID token's signature, issuer, audience, expiry and nonce are all checked.
 */
@Service
public class Federation {

    public record Provider(UUID id, String name, String kind, String issuer, String clientId, List<String> domains, boolean trustMfa,
                           boolean enabled, Instant createdAt) {}

    record Discovery(String issuer, String authorize, String token, String jwks, Instant fetchedAt) {}

    record PendingLogin(UUID providerId, String state, String nonce, String verifier, Instant expires) implements Serializable {}

    public record Result(Identity identity, boolean upstreamMfa, Provider provider) {}

    static final String PENDING = "janus.federation";

    private final JdbcClient db;
    private final Crypto crypto;
    private final Audit audit;
    private final Directory directory;
    private final JanusProperties props;
    private final JsonMapper json;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private final Map<String, Discovery> discoveries = new ConcurrentHashMap<>();
    private final Map<String, JWKSource<SecurityContext>> keySources = new ConcurrentHashMap<>();

    public Federation(JdbcClient db, Crypto crypto, Audit audit, Directory directory, JanusProperties props, JsonMapper json) {
        this.db = db;
        this.crypto = crypto;
        this.audit = audit;
        this.directory = directory;
        this.props = props;
        this.json = json;
    }

    public String callbackUrl() {
        return props.issuer().replaceAll("/+$", "") + "/federation/callback";
    }

    // ------------------------------------------------------------------ configuration
    public List<Provider> providers() {
        return db.sql("SELECT id, name, kind, issuer, client_id, domains, trust_mfa, enabled, created_at FROM identity_providers ORDER BY name")
                .query((rs, i) -> new Provider(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3), rs.getString(4), rs.getString(5),
                        Arrays.asList((String[]) rs.getArray(6).getArray()), rs.getBoolean(7), rs.getBoolean(8), rs.getTimestamp(9).toInstant())).list();
    }

    public Provider provider(UUID id) {
        return providers().stream().filter(p -> p.id().equals(id)).findFirst().orElseThrow(() -> ApiException.notFound("Identity provider"));
    }

    @Transactional
    public Provider save(UUID id, String name, String kind, String issuer, String clientId, String clientSecret, List<String> domains,
                         boolean trustMfa, boolean enabled, Actor actor) {
        if (name == null || name.isBlank()) throw ApiException.badRequest("NAME_REQUIRED", "Give the provider a name people will recognise");
        if (!Set.of("MICROSOFT", "GOOGLE", "OIDC").contains(kind)) throw ApiException.badRequest("INVALID_KIND", "Kind must be MICROSOFT, GOOGLE or OIDC");
        String iss = issuer == null ? "" : issuer.strip().replaceAll("/+$", "");
        if ("GOOGLE".equals(kind)) iss = "https://accounts.google.com";
        checkIssuer(iss);
        if ("MICROSOFT".equals(kind) && !iss.matches("https://login\\.microsoftonline\\.com/[0-9a-fA-F-]{36}/v2\\.0")) {
            throw ApiException.badRequest("TENANT_REQUIRED",
                    "Use your tenant's issuer, https://login.microsoftonline.com/<tenant id>/v2.0, so only your organisation's accounts are accepted");
        }
        if (clientId == null || clientId.isBlank()) throw ApiException.badRequest("CLIENT_ID_REQUIRED", "Enter the client id from the provider");
        List<String> doms = domains == null ? List.of() : domains.stream().map(d -> d.strip().toLowerCase(Locale.ROOT).replaceFirst("^@", ""))
                .filter(d -> !d.isBlank()).distinct().toList();
        UUID pid = id == null ? UUID.randomUUID() : id;
        if (id == null) {
            if (clientSecret == null || clientSecret.isBlank()) throw ApiException.badRequest("SECRET_REQUIRED", "Enter the client secret from the provider");
            db.sql("""
                    INSERT INTO identity_providers (id, name, kind, issuer, client_id, client_secret, domains, trust_mfa, enabled)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """).params(pid, name.strip(), kind, iss, clientId.strip(), crypto.encrypt(clientSecret.strip()), doms.toArray(new String[0]),
                    trustMfa, enabled).update();
        } else {
            int n = db.sql("""
                    UPDATE identity_providers SET name = ?, kind = ?, issuer = ?, client_id = ?, client_secret = coalesce(?, client_secret),
                           domains = ?, trust_mfa = ?, enabled = ? WHERE id = ?
                    """).params(name.strip(), kind, iss, clientId.strip(), clientSecret == null || clientSecret.isBlank() ? null : crypto.encrypt(clientSecret.strip()),
                    doms.toArray(new String[0]), trustMfa, enabled, pid).update();
            if (n == 0) throw ApiException.notFound("Identity provider");
            discoveries.remove(iss);
        }
        audit.record(actor, id == null ? "idp.created" : "idp.updated", "identity_provider", pid, name,
                Map.of("kind", kind, "issuer", iss, "domains", doms, "trustMfa", trustMfa, "enabled", enabled));
        return provider(pid);
    }

    @Transactional
    public void delete(UUID id, Actor actor) {
        Provider p = provider(id);
        db.sql("DELETE FROM identity_providers WHERE id = ?").param(id).update();
        audit.record(actor, "idp.deleted", "identity_provider", id, p.name());
    }

    /** https only, except for a provider on this machine (development and tests). */
    static void checkIssuer(String iss) {
        URI u;
        try {
            u = URI.create(iss);
        } catch (IllegalArgumentException e) {
            throw ApiException.badRequest("INVALID_ISSUER", "The issuer must be a URL");
        }
        boolean local = "localhost".equals(u.getHost()) || "127.0.0.1".equals(u.getHost());
        if (u.getHost() == null || !("https".equals(u.getScheme()) || "http".equals(u.getScheme()) && local)) {
            throw ApiException.badRequest("INVALID_ISSUER", "The issuer must be an https URL");
        }
    }

    // ------------------------------------------------------------------ sign-in
    /** Builds the provider's authorization URL and remembers state, nonce and PKCE verifier in the session. */
    public String start(UUID providerId, HttpServletRequest req) {
        Provider p = provider(providerId);
        if (!p.enabled()) throw ApiException.forbidden("PROVIDER_OFF", p.name() + " sign-in is turned off");
        Discovery d = discover(p.issuer());
        String state = Crypto.randomToken(24), nonce = Crypto.randomToken(24), verifier = Crypto.randomToken(32);
        req.getSession().setAttribute(PENDING, new PendingLogin(p.id(), state, nonce, verifier, Instant.now().plusSeconds(600)));
        String challenge = Base64Url.sha256(verifier);
        return d.authorize() + (d.authorize().contains("?") ? "&" : "?") + "response_type=code"
                + "&client_id=" + enc(p.clientId()) + "&redirect_uri=" + enc(callbackUrl()) + "&scope=" + enc("openid email profile")
                + "&state=" + state + "&nonce=" + nonce + "&code_challenge=" + challenge + "&code_challenge_method=S256"
                + "&prompt=select_account";
    }

    /** Completes the provider's redirect: checks state, exchanges the code, validates the ID token, finds the person. */
    public Result finish(String code, String state, HttpServletRequest req) {
        var s = req.getSession(false);
        PendingLogin pending = s == null ? null : (PendingLogin) s.getAttribute(PENDING);
        if (s != null) s.removeAttribute(PENDING);
        if (pending == null || pending.expires().isBefore(Instant.now()) || state == null
                || !MessageDigest.isEqual(state.getBytes(StandardCharsets.UTF_8), pending.state().getBytes(StandardCharsets.UTF_8))) {
            throw fail("The sign-in took too long or came from another browser. Start again.");
        }
        Provider p = provider(pending.providerId());
        Discovery d = discover(p.issuer());
        String secret = db.sql("SELECT client_secret FROM identity_providers WHERE id = ?").param(p.id()).query(String.class).single();
        String idToken = exchange(d, p, crypto.decrypt(secret), code, pending.verifier());
        JWTClaimsSet claims = verify(d, p, idToken, pending.nonce());
        String who = identifyingClaim(p, claims);
        if (!p.domains().isEmpty() && p.domains().stream().noneMatch(dom -> who.endsWith("@" + dom))) {
            throw fail(who + " isn't in a domain allowed to sign in with " + p.name() + ".");
        }
        Identity identity = directory.findByUsername(who)
                .orElseThrow(() -> fail("There's no " + orgName() + " account for " + who + ". Ask your IT team."));
        boolean mfa = false;
        if (p.trustMfa()) {
            Object amr = claims.getClaim("amr");
            mfa = amr instanceof List<?> l && l.stream().anyMatch(x -> "mfa".equals(String.valueOf(x)));
        }
        return new Result(identity, mfa, p);
    }

    String identifyingClaim(Provider p, JWTClaimsSet c) {
        try {
            if ("MICROSOFT".equals(p.kind())) {
                String upn = c.getStringClaim("preferred_username");
                if (upn == null || !upn.contains("@")) throw fail("Microsoft didn't send a sign-in name for this account.");
                return upn.toLowerCase(Locale.ROOT);
            }
            String email = c.getStringClaim("email");
            Boolean verified = c.getBooleanClaim("email_verified");
            if (email == null || !Boolean.TRUE.equals(verified)) throw fail(p.name() + " didn't confirm this account's email address.");
            return email.toLowerCase(Locale.ROOT);
        } catch (java.text.ParseException e) {
            throw fail(p.name() + " sent an unreadable ID token.");
        }
    }

    String exchange(Discovery d, Provider p, String secret, String code, String verifier) {
        if (code == null || code.isBlank()) throw fail(p.name() + " didn't return a sign-in code.");
        String form = "grant_type=authorization_code&code=" + enc(code) + "&redirect_uri=" + enc(callbackUrl())
                + "&client_id=" + enc(p.clientId()) + "&client_secret=" + enc(secret) + "&code_verifier=" + enc(verifier);
        try {
            HttpResponse<String> r = http.send(HttpRequest.newBuilder(URI.create(d.token())).timeout(Duration.ofSeconds(10))
                    .header("Content-Type", "application/x-www-form-urlencoded").header("Accept", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(form)).build(), HttpResponse.BodyHandlers.ofString());
            JsonNode body = json.readTree(r.body());
            if (r.statusCode() != 200 || !body.hasNonNull("id_token")) {
                throw fail(p.name() + " refused the sign-in: " + body.path("error_description").asString(body.path("error").asString("HTTP " + r.statusCode())));
            }
            return body.get("id_token").asString();
        } catch (ApiException e) {
            throw e;
        } catch (Exception e) {
            throw fail("Couldn't reach " + p.name() + ". Try again.");
        }
    }

    JWTClaimsSet verify(Discovery d, Provider p, String idToken, String nonce) {
        var processor = new DefaultJWTProcessor<SecurityContext>();
        JWKSource<SecurityContext> keys = keySources.computeIfAbsent(d.jwks(), u -> {
            try {
                return JWKSourceBuilder.create(URI.create(u).toURL()).build();
            } catch (java.net.MalformedURLException e) {
                throw new IllegalStateException(e);
            }
        });
        processor.setJWSKeySelector(new JWSVerificationKeySelector<>(Set.of(JWSAlgorithm.RS256, JWSAlgorithm.ES256), keys));
        processor.setJWTClaimsSetVerifier(new DefaultJWTClaimsVerifier<>(p.clientId(),
                new JWTClaimsSet.Builder().issuer(d.issuer()).claim("nonce", nonce).build(), Set.of("sub", "exp", "iat")));
        try {
            return processor.process(idToken, null);
        } catch (Exception e) {
            throw fail(p.name() + "'s ID token didn't pass verification (" + e.getMessage() + ").");
        }
    }

    Discovery discover(String issuer) {
        Discovery cached = discoveries.get(issuer);
        if (cached != null && cached.fetchedAt().isAfter(Instant.now().minus(Duration.ofHours(1)))) return cached;
        try {
            HttpResponse<String> r = http.send(HttpRequest.newBuilder(URI.create(issuer + "/.well-known/openid-configuration"))
                    .timeout(Duration.ofSeconds(10)).GET().build(), HttpResponse.BodyHandlers.ofString());
            JsonNode doc = json.readTree(r.body());
            if (r.statusCode() != 200 || !issuer.equals(doc.path("issuer").asString(""))) {
                throw fail("The provider's discovery document doesn't match its issuer " + issuer + ".");
            }
            Discovery d = new Discovery(issuer, doc.get("authorization_endpoint").asString(), doc.get("token_endpoint").asString(),
                    doc.get("jwks_uri").asString(), Instant.now());
            discoveries.put(issuer, d);
            return d;
        } catch (ApiException e) {
            throw e;
        } catch (Exception e) {
            throw fail("Couldn't reach the sign-in provider at " + issuer + ".");
        }
    }

    String orgName() {
        return props.orgName() == null || props.orgName().isBlank() ? "Janus" : props.orgName();
    }

    static ApiException fail(String message) {
        return new ApiException(HttpStatus.UNAUTHORIZED, "FEDERATION_FAILED", message);
    }

    static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    static final class Base64Url {
        static String sha256(String v) {
            try {
                return java.util.Base64.getUrlEncoder().withoutPadding()
                        .encodeToString(MessageDigest.getInstance("SHA-256").digest(v.getBytes(StandardCharsets.US_ASCII)));
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }
    }
}
