package io.janus.passkey;

import com.webauthn4j.WebAuthnManager;
import com.webauthn4j.converter.AttestedCredentialDataConverter;
import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.credential.CredentialRecordImpl;
import com.webauthn4j.data.AuthenticationData;
import com.webauthn4j.data.AuthenticationParameters;
import com.webauthn4j.data.PublicKeyCredentialParameters;
import com.webauthn4j.data.PublicKeyCredentialType;
import com.webauthn4j.data.RegistrationData;
import com.webauthn4j.data.RegistrationParameters;
import com.webauthn4j.data.attestation.authenticator.AttestedCredentialData;
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier;
import com.webauthn4j.data.attestation.statement.NoneAttestationStatement;
import com.webauthn4j.data.client.Origin;
import com.webauthn4j.data.client.challenge.DefaultChallenge;
import com.webauthn4j.server.ServerProperty;
import com.webauthn4j.verifier.exception.VerificationException;
import io.janus.common.ApiException;
import io.janus.common.Audit;
import io.janus.common.Audit.Actor;
import io.janus.common.JanusProperties;
import io.janus.identity.Identity;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.Serializable;
import java.net.URI;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Passkeys (WebAuthn): phishing-resistant sign-in with a key held by the person's device, unlocked by their
 * fingerprint, face or PIN. A passkey sign-in requires user verification, so on its own it counts as MFA.
 *
 * Options are produced in the WebAuthn JSON format browsers accept (PublicKeyCredentialCreationOptionsJSON);
 * responses are verified by webauthn4j against the challenge kept in the server session, Janus's origin
 * and relying-party id (the issuer's host). The public key and signature counter are stored; a counter that
 * goes backwards (a cloned authenticator) is refused.
 */
@Service
public class Passkeys {

    static final String REG_CHALLENGE = "janus.webauthn.reg";
    static final String AUTH_CHALLENGE = "janus.webauthn.auth";
    static final SecureRandom RANDOM = new SecureRandom();
    static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    static final Base64.Decoder D64 = Base64.getUrlDecoder();

    record Challenge(byte[] value, Instant expires, UUID identityId) implements Serializable {}

    public record Passkey(String id, String name, String transports, Instant createdAt, Instant lastUsedAt) {}

    private final JdbcClient db;
    private final Audit audit;
    private final JanusProperties props;
    private final WebAuthnManager webauthn = WebAuthnManager.createNonStrictWebAuthnManager();
    private final AttestedCredentialDataConverter converter = new AttestedCredentialDataConverter(new ObjectConverter());

    public Passkeys(JdbcClient db, Audit audit, JanusProperties props) {
        this.db = db;
        this.audit = audit;
        this.props = props;
    }

    public String rpId() {
        return URI.create(props.issuer()).getHost();
    }

    Origin origin() {
        URI u = URI.create(props.issuer());
        return new Origin(u.getScheme() + "://" + u.getHost() + (u.getPort() > 0 ? ":" + u.getPort() : ""));
    }

    // ------------------------------------------------------------------ registration
    public Map<String, Object> registrationOptions(Identity who, HttpServletRequest req) {
        byte[] challenge = challenge(req, REG_CHALLENGE, who.id());
        Map<String, Object> o = new LinkedHashMap<>();
        o.put("challenge", B64.encodeToString(challenge));
        o.put("rp", Map.of("id", rpId(), "name", props.orgName() == null || props.orgName().isBlank() ? "Janus" : props.orgName()));
        o.put("user", Map.of("id", B64.encodeToString(uuidBytes(who.id())), "name", who.username(), "displayName", who.displayName()));
        o.put("pubKeyCredParams", List.of(Map.of("type", "public-key", "alg", -7), Map.of("type", "public-key", "alg", -257)));
        o.put("timeout", 120000);
        o.put("attestation", "none");
        o.put("authenticatorSelection", Map.of("residentKey", "required", "requireResidentKey", true, "userVerification", "required"));
        o.put("excludeCredentials", list(who.id()).stream().map(p -> Map.of("type", "public-key", "id", p.id())).toList());
        return o;
    }

    @Transactional
    public Passkey register(Identity who, String name, String responseJson, HttpServletRequest req) {
        Challenge c = take(req, REG_CHALLENGE);
        if (c == null || !who.id().equals(c.identityId())) throw ApiException.badRequest("NO_CHALLENGE", "Start again: the passkey request expired.");
        RegistrationData data;
        try {
            data = webauthn.verifyRegistrationResponseJSON(responseJson, new RegistrationParameters(
                    new ServerProperty(origin(), rpId(), new DefaultChallenge(c.value())),
                    List.of(new PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, COSEAlgorithmIdentifier.ES256),
                            new PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, COSEAlgorithmIdentifier.RS256)),
                    true, true));
        } catch (VerificationException | com.webauthn4j.converter.exception.DataConversionException e) {
            throw ApiException.badRequest("PASSKEY_REJECTED", "That passkey couldn't be verified: " + e.getMessage());
        }
        var authData = data.getAttestationObject().getAuthenticatorData();
        AttestedCredentialData acd = authData.getAttestedCredentialData();
        String id = B64.encodeToString(acd.getCredentialId());
        String transports = data.getTransports() == null ? null : String.join(",", data.getTransports().stream().map(t -> t.getValue()).toList());
        String label = name == null || name.isBlank() ? "Passkey" : name.strip();
        if (label.length() > 100) label = label.substring(0, 100);
        db.sql("""
                INSERT INTO webauthn_credentials (credential_id, identity_id, credential_data, sign_count, name, transports)
                VALUES (?, ?, ?, ?, ?, ?)
                """).params(id, who.id(), converter.convert(acd), authData.getSignCount(), label, transports).update();
        audit.record(new Actor(who.id(), who.username()), "identity.passkey_added", "identity", who.id(), who.username(), Map.of("name", label));
        return list(who.id()).stream().filter(p -> p.id().equals(id)).findFirst().orElseThrow();
    }

    // ------------------------------------------------------------------ authentication
    /** For signing in (any discoverable passkey), or for MFA (only this person's passkeys). */
    public Map<String, Object> authenticationOptions(UUID onlyFor, HttpServletRequest req) {
        byte[] challenge = challenge(req, AUTH_CHALLENGE, onlyFor);
        Map<String, Object> o = new LinkedHashMap<>();
        o.put("challenge", B64.encodeToString(challenge));
        o.put("rpId", rpId());
        o.put("timeout", 120000);
        o.put("userVerification", "required");
        o.put("allowCredentials", onlyFor == null ? List.of()
                : list(onlyFor).stream().map(p -> Map.of("type", "public-key", "id", p.id())).toList());
        return o;
    }

    /** Verifies an assertion and returns whose passkey it was. */
    @Transactional
    public UUID authenticate(String responseJson, HttpServletRequest req) {
        Challenge c = take(req, AUTH_CHALLENGE);
        if (c == null) throw ApiException.badRequest("NO_CHALLENGE", "Start again: the passkey request expired.");
        AuthenticationData data;
        try {
            data = webauthn.parseAuthenticationResponseJSON(responseJson);
        } catch (RuntimeException e) {
            throw rejected("the response couldn't be read");
        }
        String id = B64.encodeToString(data.getCredentialId());
        var row = db.sql("SELECT identity_id, credential_data, sign_count FROM webauthn_credentials WHERE credential_id = ? FOR UPDATE")
                .param(id).query((rs, i) -> new Object[]{rs.getObject(1, UUID.class), rs.getBytes(2), rs.getLong(3)}).optional()
                .orElseThrow(() -> rejected("this passkey isn't registered here"));
        UUID owner = (UUID) row[0];
        if (c.identityId() != null && !c.identityId().equals(owner)) throw rejected("this passkey belongs to someone else");
        if (data.getUserHandle() != null && data.getUserHandle().length > 0 && !owner.equals(uuid(data.getUserHandle()))) {
            throw rejected("the passkey's user doesn't match");
        }
        AttestedCredentialData acd = converter.convert((byte[]) row[1]);
        var record = new CredentialRecordImpl(new NoneAttestationStatement(), true, null, null, (Long) row[2], acd, null, null, null, null);
        try {
            webauthn.verify(data, new AuthenticationParameters(new ServerProperty(origin(), rpId(), new DefaultChallenge(c.value())),
                    record, List.of(data.getCredentialId()), true, true));
        } catch (VerificationException e) {
            throw rejected(e.getMessage());
        }
        long count = data.getAuthenticatorData().getSignCount();
        db.sql("UPDATE webauthn_credentials SET sign_count = ?, last_used_at = now() WHERE credential_id = ?").params(count, id).update();
        return owner;
    }

    private ApiException rejected(String why) {
        return new ApiException(HttpStatus.UNAUTHORIZED, "PASSKEY_REJECTED", "That passkey didn't work: " + why + ".");
    }

    // ------------------------------------------------------------------ management
    public List<Passkey> list(UUID identityId) {
        return db.sql("SELECT credential_id, name, transports, created_at, last_used_at FROM webauthn_credentials WHERE identity_id = ? ORDER BY created_at")
                .param(identityId).query((rs, i) -> new Passkey(rs.getString(1), rs.getString(2), rs.getString(3), rs.getTimestamp(4).toInstant(),
                        rs.getTimestamp(5) == null ? null : rs.getTimestamp(5).toInstant())).list();
    }

    @Transactional
    public boolean remove(UUID identityId, String credentialId, Actor actor, String username) {
        int n = db.sql("DELETE FROM webauthn_credentials WHERE identity_id = ? AND credential_id = ?").params(identityId, credentialId).update();
        if (n > 0) audit.record(actor, "identity.passkey_removed", "identity", identityId, username);
        return n > 0;
    }

    // ------------------------------------------------------------------ helpers
    private byte[] challenge(HttpServletRequest req, String key, UUID identityId) {
        byte[] b = new byte[32];
        RANDOM.nextBytes(b);
        req.getSession().setAttribute(key, new Challenge(b, Instant.now().plusSeconds(180), identityId));
        return b;
    }

    /** Each challenge is used at most once. */
    private Challenge take(HttpServletRequest req, String key) {
        var s = req.getSession(false);
        if (s == null) return null;
        Challenge c = (Challenge) s.getAttribute(key);
        s.removeAttribute(key);
        return c == null || c.expires().isBefore(Instant.now()) ? null : c;
    }

    static byte[] uuidBytes(UUID id) {
        return ByteBuffer.allocate(16).putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits()).array();
    }

    static UUID uuid(byte[] b) {
        if (b.length != 16) return null;
        ByteBuffer bb = ByteBuffer.wrap(b);
        return new UUID(bb.getLong(), bb.getLong());
    }
}
