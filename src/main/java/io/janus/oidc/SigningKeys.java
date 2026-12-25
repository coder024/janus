package io.janus.oidc;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import io.janus.common.Audit;
import io.janus.common.Audit.Actor;
import io.janus.common.Crypto;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

/**
 * RSA signing keys for tokens, stored encrypted in the database so every instance signs with the same key.
 * Rotation: the new key becomes ACTIVE and signs from now on; the old one stays PREVIOUS and is still
 * published in the JWKS so tokens it signed keep verifying until they expire. Retiring removes it from the JWKS.
 */
@Service
public class SigningKeys {

    public record KeyInfo(String kid, String status, Instant createdAt, Instant retiredAt) {}

    private final JdbcClient db;
    private final Crypto crypto;
    private final Audit audit;
    private final AtomicReference<List<RSAKey>> cache = new AtomicReference<>();

    public SigningKeys(JdbcClient db, Crypto crypto, Audit audit) {
        this.db = db;
        this.crypto = crypto;
        this.audit = audit;
    }

    /** The key that signs new tokens. Creates the first key if there is none. */
    public RSAKey active() {
        return published().stream().filter(k -> KeyUse.SIGNATURE.equals(k.getKeyUse()) && isActive(k)).findFirst()
                .orElseGet(() -> {
                    ensureKey();
                    return published().stream().filter(this::isActive).findFirst().orElseThrow();
                });
    }

    private boolean isActive(RSAKey k) {
        return k.getKeyID().equals(activeKid());
    }

    private String activeKid() {
        return db.sql("SELECT kid FROM signing_keys WHERE status = 'ACTIVE'").query(String.class).optional().orElse("");
    }

    /** ACTIVE and PREVIOUS keys, with private parts (for the encoder) - the JWKS endpoint publishes only public parts. */
    public List<RSAKey> published() {
        List<RSAKey> keys = cache.get();
        if (keys == null) {
            keys = db.sql("SELECT kid, private_key, public_key FROM signing_keys WHERE status IN ('ACTIVE', 'PREVIOUS') ORDER BY created_at DESC")
                    .query((rs, i) -> toJwk(rs.getString(1), crypto.decrypt(rs.getString(2)), rs.getString(3))).list();
            cache.set(keys);
        }
        return keys;
    }

    public List<KeyInfo> list() {
        return db.sql("SELECT kid, status, created_at, retired_at FROM signing_keys ORDER BY created_at DESC")
                .query((rs, i) -> new KeyInfo(rs.getString(1), rs.getString(2), rs.getTimestamp(3).toInstant(),
                        rs.getTimestamp(4) == null ? null : rs.getTimestamp(4).toInstant())).list();
    }

    @Transactional
    public void ensureKey() {
        db.sql("SELECT pg_advisory_xact_lock(4242)").query(Object.class).optional();
        if (db.sql("SELECT count(*) FROM signing_keys WHERE status = 'ACTIVE'").query(Long.class).single() == 0) {
            insert(newKeyPair(), "ACTIVE");
            cache.set(null);
        }
    }

    @Transactional
    public String rotate(Actor actor) {
        db.sql("SELECT pg_advisory_xact_lock(4242)").query(Object.class).optional();
        db.sql("UPDATE signing_keys SET status = 'RETIRED', retired_at = now() WHERE status = 'PREVIOUS'").update();
        db.sql("UPDATE signing_keys SET status = 'PREVIOUS' WHERE status = 'ACTIVE'").update();
        String kid = insert(newKeyPair(), "ACTIVE");
        cache.set(null);
        audit.record(actor, "signing_key.rotated", "signing_key", kid, kid);
        return kid;
    }

    @Transactional
    public void retirePrevious(Actor actor) {
        int n = db.sql("UPDATE signing_keys SET status = 'RETIRED', retired_at = now() WHERE status = 'PREVIOUS'").update();
        cache.set(null);
        if (n > 0) audit.record(actor, "signing_key.retired", "signing_key", null, "previous key");
    }

    public void invalidate() {
        cache.set(null);
    }

    private String insert(KeyPair kp, String status) {
        String kid = "gh-" + Crypto.randomToken(9);
        db.sql("INSERT INTO signing_keys (kid, private_key, public_key, status) VALUES (?, ?, ?, ?)")
                .params(kid, crypto.encrypt(Base64.getEncoder().encodeToString(kp.getPrivate().getEncoded())),
                        Base64.getEncoder().encodeToString(kp.getPublic().getEncoded()), status).update();
        return kid;
    }

    private static KeyPair newKeyPair() {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
            g.initialize(2048);
            return g.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static RSAKey toJwk(String kid, String privateB64, String publicB64) {
        try {
            KeyFactory kf = KeyFactory.getInstance("RSA");
            RSAPublicKey pub = (RSAPublicKey) kf.generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(publicB64)));
            RSAPrivateKey priv = (RSAPrivateKey) kf.generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(privateB64)));
            return new RSAKey.Builder(pub).privateKey(priv).keyID(kid).keyUse(KeyUse.SIGNATURE).algorithm(JWSAlgorithm.RS256).build();
        } catch (Exception e) {
            throw new IllegalStateException("Unreadable signing key " + kid, e);
        }
    }

    static List<JWK> asJwks(List<RSAKey> keys) {
        return List.copyOf(keys);
    }
}
