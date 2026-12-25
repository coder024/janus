package io.janus.common;

import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;

/**
 * Encryption for secrets Janus must be able to read back (TOTP secrets, signing keys,
 * downstream SCIM tokens): AES-256-GCM with a random 96-bit nonce, stored as "v1:" + base64(nonce || ciphertext).
 * Secrets that only need checking (passwords, SCIM bearer tokens, one-time links) are hashed instead.
 */
@Component
public class Crypto {

    private static final SecureRandom RANDOM = new SecureRandom();
    private final SecretKeySpec key;

    public Crypto(JanusProperties props) {
        byte[] raw = deriveKey(props.encryptionKey());
        this.key = new SecretKeySpec(raw, "AES");
    }

    /** Accepts a base64 32-byte key, or any passphrase (hashed to 32 bytes with SHA-256). */
    static byte[] deriveKey(String configured) {
        if (configured == null || configured.isBlank()) {
            throw new IllegalStateException("JANUS_ENCRYPTION_KEY is not set");
        }
        try {
            byte[] decoded = Base64.getDecoder().decode(configured);
            if (decoded.length == 32) return decoded;
        } catch (IllegalArgumentException ignored) {
            // not base64: treat as a passphrase
        }
        return sha256(configured.getBytes(StandardCharsets.UTF_8));
    }

    public String encrypt(String plaintext) {
        if (plaintext == null) return null;
        try {
            byte[] nonce = new byte[12];
            RANDOM.nextBytes(nonce);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
            byte[] ct = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
            byte[] out = new byte[nonce.length + ct.length];
            System.arraycopy(nonce, 0, out, 0, nonce.length);
            System.arraycopy(ct, 0, out, nonce.length, ct.length);
            return "v1:" + Base64.getEncoder().encodeToString(out);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Encryption failed", e);
        }
    }

    public String decrypt(String stored) {
        if (stored == null) return null;
        if (!stored.startsWith("v1:")) throw new IllegalStateException("Unknown ciphertext format");
        try {
            byte[] in = Base64.getDecoder().decode(stored.substring(3));
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, in, 0, 12));
            return new String(cipher.doFinal(in, 12, in.length - 12), StandardCharsets.UTF_8);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Decryption failed: wrong JANUS_ENCRYPTION_KEY?", e);
        }
    }

    /** A URL-safe random token with the given number of random bytes. */
    public static String randomToken(int bytes) {
        byte[] b = new byte[bytes];
        RANDOM.nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    public static String sha256Hex(String value) {
        return HexFormat.of().formatHex(sha256(value.getBytes(StandardCharsets.UTF_8)));
    }

    private static byte[] sha256(byte[] in) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(in);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
