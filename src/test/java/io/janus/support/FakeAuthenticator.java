package io.janus.support;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;

/**
 * A software passkey for tests: an ES256 key pair and a counter, producing the same JSON a browser's
 * navigator.credentials.create()/get() gives @simplewebauthn/browser (attestation "none").
 */
public class FakeAuthenticator {

    static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    final KeyPair keys;
    public final byte[] credentialId = new byte[32];
    public String origin;
    public long counter = 0;
    byte[] userHandle;

    public FakeAuthenticator(String origin) {
        this.origin = origin;
        new SecureRandom().nextBytes(credentialId);
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"));
            keys = g.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public String id() {
        return B64.encodeToString(credentialId);
    }

    /** The registration response for options from /api/me/passkeys/options. */
    public Map<String, Object> create(String challenge, String rpId, String userHandleB64) {
        userHandle = Base64.getUrlDecoder().decode(userHandleB64);
        byte[] clientData = clientData("webauthn.create", challenge);
        ByteArrayOutputStream ad = new ByteArrayOutputStream();
        ad.writeBytes(sha256(rpId.getBytes(StandardCharsets.UTF_8)));
        ad.write(0x45); // UP | UV | AT
        ad.writeBytes(ByteBuffer.allocate(4).putInt((int) counter).array());
        ad.writeBytes(new byte[16]); // AAGUID
        ad.writeBytes(ByteBuffer.allocate(2).putShort((short) credentialId.length).array());
        ad.writeBytes(credentialId);
        ad.writeBytes(coseKey());
        byte[] authData = ad.toByteArray();
        ByteArrayOutputStream att = new ByteArrayOutputStream();
        att.write(0xA3);
        text(att, "fmt");
        text(att, "none");
        text(att, "attStmt");
        att.write(0xA0);
        text(att, "authData");
        att.write(0x59);
        att.writeBytes(ByteBuffer.allocate(2).putShort((short) authData.length).array());
        att.writeBytes(authData);
        return Map.of("id", id(), "rawId", id(), "type", "public-key", "clientExtensionResults", Map.of(), "authenticatorAttachment", "platform",
                "response", Map.of("clientDataJSON", B64.encodeToString(clientData), "attestationObject", B64.encodeToString(att.toByteArray()),
                        "transports", java.util.List.of("internal")));
    }

    /** The authentication response for options from /api/session/passkey/options. */
    public Map<String, Object> get(String challenge, String rpId) {
        counter++;
        byte[] clientData = clientData("webauthn.get", challenge);
        ByteArrayOutputStream ad = new ByteArrayOutputStream();
        ad.writeBytes(sha256(rpId.getBytes(StandardCharsets.UTF_8)));
        ad.write(0x05); // UP | UV
        ad.writeBytes(ByteBuffer.allocate(4).putInt((int) counter).array());
        byte[] authData = ad.toByteArray();
        try {
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initSign(keys.getPrivate());
            s.update(authData);
            s.update(sha256(clientData));
            byte[] sig = s.sign();
            return Map.of("id", id(), "rawId", id(), "type", "public-key", "clientExtensionResults", Map.of(),
                    "response", Map.of("clientDataJSON", B64.encodeToString(clientData), "authenticatorData", B64.encodeToString(authData),
                            "signature", B64.encodeToString(sig), "userHandle", B64.encodeToString(userHandle)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    byte[] clientData(String type, String challenge) {
        return ("{\"type\":\"" + type + "\",\"challenge\":\"" + challenge + "\",\"origin\":\"" + origin + "\",\"crossOrigin\":false}")
                .getBytes(StandardCharsets.UTF_8);
    }

    byte[] coseKey() {
        ECPublicKey pub = (ECPublicKey) keys.getPublic();
        ByteArrayOutputStream k = new ByteArrayOutputStream();
        k.writeBytes(new byte[]{(byte) 0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20});
        k.writeBytes(fixed(pub.getW().getAffineX()));
        k.writeBytes(new byte[]{0x22, 0x58, 0x20});
        k.writeBytes(fixed(pub.getW().getAffineY()));
        return k.toByteArray();
    }

    static byte[] fixed(BigInteger v) {
        byte[] b = v.toByteArray();
        if (b.length == 32) return b;
        if (b.length > 32) return Arrays.copyOfRange(b, b.length - 32, b.length);
        byte[] out = new byte[32];
        System.arraycopy(b, 0, out, 32 - b.length, b.length);
        return out;
    }

    static void text(ByteArrayOutputStream o, String s) {
        byte[] b = s.getBytes(StandardCharsets.UTF_8);
        o.write(0x60 + b.length);
        o.writeBytes(b);
    }

    static byte[] sha256(byte[] b) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(b);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
