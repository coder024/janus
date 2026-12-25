package io.janus.auth;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

class TotpTest {

    /** RFC 6238 Appendix B, SHA-1 secret "12345678901234567890". The RFC lists 8 digits; authenticator apps use the last 6. */
    static final String RFC_SECRET = Totp.base32("12345678901234567890".getBytes(StandardCharsets.US_ASCII));

    @Test
    void matchesTheRfc6238TestVectors() {
        assertThat(Totp.code(RFC_SECRET, Totp.step(59))).isEqualTo("287082");
        assertThat(Totp.code(RFC_SECRET, Totp.step(1111111109))).isEqualTo("081804");
        assertThat(Totp.code(RFC_SECRET, Totp.step(1234567890))).isEqualTo("005924");
        assertThat(Totp.code(RFC_SECRET, Totp.step(2000000000))).isEqualTo("279037");
    }

    @Test
    void acceptsOneStepOfClockDriftButNotMore() {
        long now = 1_800_000_000L;
        assertThat(Totp.verify(RFC_SECRET, Totp.code(RFC_SECRET, Totp.step(now) - 1), now)).isPresent();
        assertThat(Totp.verify(RFC_SECRET, Totp.code(RFC_SECRET, Totp.step(now) + 1), now)).isPresent();
        assertThat(Totp.verify(RFC_SECRET, Totp.code(RFC_SECRET, Totp.step(now) - 2), now)).isEmpty();
        assertThat(Totp.verify(RFC_SECRET, "12345", now)).isEmpty();
        assertThat(Totp.verify(RFC_SECRET, null, now)).isEmpty();
    }

    @Test
    void base32RoundTripsAndUrisAreWhatAuthenticatorsExpect() {
        String s = Totp.newSecret();
        assertThat(s).hasSize(32).matches("[A-Z2-7]+");
        assertThat(Totp.base32(Totp.unbase32(s))).isEqualTo(s);
        assertThat(Totp.uri("Janus", "a@b.example", s)).startsWith("otpauth://totp/Janus:a%40b.example?secret=" + s);
    }
}
