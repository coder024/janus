package io.janus.saml;

import io.janus.common.Audit;
import io.janus.common.Audit.Actor;
import io.janus.common.Crypto;
import io.janus.common.JanusProperties;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.net.URI;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The key and self-signed certificate that sign SAML responses. SAML service providers pin this certificate
 * (from Janus's metadata), so it is long-lived and rotated deliberately, separately from OIDC keys.
 */
@Service
public class SamlKeys {

    public record SigningKey(String id, PrivateKey privateKey, X509Certificate certificate) {}

    private final JdbcClient db;
    private final Crypto crypto;
    private final Audit audit;
    private final JanusProperties props;
    private final AtomicReference<SigningKey> cache = new AtomicReference<>();

    public SamlKeys(JdbcClient db, Crypto crypto, Audit audit, JanusProperties props) {
        this.db = db;
        this.crypto = crypto;
        this.audit = audit;
        this.props = props;
    }

    public SigningKey active() {
        SigningKey k = cache.get();
        if (k != null) return k;
        ensureKey();
        k = db.sql("SELECT id, private_key, certificate FROM saml_keys WHERE status = 'ACTIVE'").query((rs, i) -> load(rs.getString(1),
                crypto.decrypt(rs.getString(2)), rs.getString(3))).single();
        cache.set(k);
        return k;
    }

    @Transactional
    public void ensureKey() {
        db.sql("SELECT pg_advisory_xact_lock(4343)").query(Object.class).optional();
        if (db.sql("SELECT count(*) FROM saml_keys WHERE status = 'ACTIVE'").query(Long.class).single() == 0) insert();
    }

    @Transactional
    public String rotate(Actor actor) {
        db.sql("SELECT pg_advisory_xact_lock(4343)").query(Object.class).optional();
        db.sql("UPDATE saml_keys SET status = 'RETIRED' WHERE status = 'ACTIVE'").update();
        String id = insert();
        cache.set(null);
        audit.record(actor, "saml_key.rotated", "saml_key", id, id);
        return id;
    }

    private String insert() {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
            g.initialize(2048);
            KeyPair kp = g.generateKeyPair();
            String host = URI.create(props.issuer()).getHost();
            X500Name subject = new X500Name("CN=" + host + " SAML signing, O=Janus");
            Instant now = Instant.now();
            var builder = new JcaX509v3CertificateBuilder(subject, new BigInteger(64, new SecureRandom()),
                    Date.from(now.minus(Duration.ofDays(1))), Date.from(now.plus(Duration.ofDays(3650))), subject, kp.getPublic());
            X509Certificate cert = new JcaX509CertificateConverter().getCertificate(
                    builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(kp.getPrivate())));
            String id = "saml-" + Crypto.randomToken(9);
            db.sql("INSERT INTO saml_keys (id, private_key, certificate, status) VALUES (?, ?, ?, 'ACTIVE')")
                    .params(id, crypto.encrypt(Base64.getEncoder().encodeToString(kp.getPrivate().getEncoded())),
                            Base64.getEncoder().encodeToString(cert.getEncoded())).update();
            return id;
        } catch (Exception e) {
            throw new IllegalStateException("Could not create the SAML signing certificate", e);
        }
    }

    private static SigningKey load(String id, String privateB64, String certB64) {
        try {
            PrivateKey pk = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(privateB64)));
            X509Certificate cert = (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(Base64.getDecoder().decode(certB64)));
            return new SigningKey(id, pk, cert);
        } catch (Exception e) {
            throw new IllegalStateException("Unreadable SAML key " + id, e);
        }
    }
}
