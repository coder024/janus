package io.janus.support;

import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.SignedJWT;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

/** Drives the authorization code + PKCE flow the way a real relying party and browser would. */
public class Oidc {

    public static final String REDIRECT = "http://localhost:9999/callback";

    public final Browser browser;
    final String clientId, secret;
    String verifier;

    public Oidc(Browser browser, String clientId, String secret) {
        this.browser = browser;
        this.clientId = clientId;
        this.secret = secret;
    }

    /** GET /oauth2/authorize as a browser. Returns the response (302 to /login, to the app, or to /signin/blocked). */
    public Browser.Res authorize() {
        byte[] v = new byte[32];
        new SecureRandom().nextBytes(v);
        verifier = Base64.getUrlEncoder().withoutPadding().encodeToString(v);
        String challenge;
        try {
            challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
                    MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        String q = "response_type=code&client_id=" + clientId + "&scope=" + enc("openid profile email") + "&redirect_uri=" + enc(REDIRECT)
                + "&state=st&nonce=n1&code_challenge=" + challenge + "&code_challenge_method=S256";
        return browser.getHtml("/oauth2/authorize?" + q);
    }

    /** Follows a redirect the login API returned (the saved authorize request). */
    public Browser.Res resume(String url) {
        return browser.getHtml(url);
    }

    public static String code(Browser.Res redirectToApp) {
        String loc = redirectToApp.location();
        if (loc == null || !loc.startsWith(REDIRECT)) return null;
        for (String kv : URI.create(loc).getRawQuery().split("&")) if (kv.startsWith("code=")) return kv.substring(5);
        return null;
    }

    public Browser.Res token(String code) {
        Map<String, String> form = new HashMap<>(Map.of("grant_type", "authorization_code", "code", code, "redirect_uri", REDIRECT, "code_verifier", verifier));
        return browser.postForm("/oauth2/token", form, "Authorization", basic());
    }

    public Browser.Res refresh(String refreshToken) {
        return browser.postForm("/oauth2/token", Map.of("grant_type", "refresh_token", "refresh_token", refreshToken), "Authorization", basic());
    }

    String basic() {
        return "Basic " + Base64.getEncoder().encodeToString((enc(clientId) + ":" + enc(secret)).getBytes(StandardCharsets.UTF_8));
    }

    /** Verifies a JWT's signature against the published JWKS and returns its claims. */
    public Map<String, Object> verify(String jwt) {
        try {
            SignedJWT s = SignedJWT.parse(jwt);
            JWKSet set = JWKSet.parse(browser.get("/oauth2/jwks").body());
            RSAKey key = (RSAKey) set.getKeyByKeyId(s.getHeader().getKeyID());
            if (key == null) throw new AssertionError("Key " + s.getHeader().getKeyID() + " is not in the JWKS");
            if (!s.verify(new RSASSAVerifier(key))) throw new AssertionError("Bad signature");
            return s.getJWTClaimsSet().getClaims();
        } catch (java.text.ParseException | com.nimbusds.jose.JOSEException e) {
            throw new AssertionError(e);
        }
    }

    static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }
}
