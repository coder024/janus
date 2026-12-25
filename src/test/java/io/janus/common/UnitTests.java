package io.janus.common;

import io.janus.governance.Certifications;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class UnitTests {

    static JanusProperties props(String key, String issuer, boolean demo, boolean allowHttp) {
        return new JanusProperties(issuer, key, new JanusProperties.Tokens(Duration.ofMinutes(5), Duration.ofHours(8)),
                new JanusProperties.Session(Duration.ofHours(8), 5), null, demo, "x",
                new JanusProperties.Provisioning(true, Duration.ofSeconds(5), 8, allowHttp),
                new JanusProperties.Mail("", 587, null, null, "a@b.example", true), "Test Org");
    }

    static final String KEY = "qvLY4m3o7m2HFRnTQe0mNVoU6bTgq5y1V7w2X6vU2nA=";

    @Test
    void encryptionRoundTripsWithAFreshNonceEachTime() {
        Crypto c = new Crypto(props(KEY, "https://id.example.com", false, false));
        String a = c.encrypt("JBSWY3DPEHPK3PXP"), b = c.encrypt("JBSWY3DPEHPK3PXP");
        assertThat(a).startsWith("v1:").isNotEqualTo(b);
        assertThat(c.decrypt(a)).isEqualTo("JBSWY3DPEHPK3PXP");
        Crypto other = new Crypto(props("another passphrase entirely", "https://id.example.com", false, false));
        assertThatThrownBy(() -> other.decrypt(a)).hasMessageContaining("wrong JANUS_ENCRYPTION_KEY");
    }

    @Test
    void productionRefusesUnsafeSettings() {
        StartupChecks bad = new StartupChecks(props("dev-only-encryption-key-change-me", "http://localhost:8080", true, true), "production", "janus", false);
        assertThat(bad.problems()).hasSize(6);
        assertThatThrownBy(bad::check).hasMessageContaining("JANUS_ENCRYPTION_KEY");
        new StartupChecks(props(KEY, "https://id.example.com", false, false), "production", "a-real-password", true).check();
        new StartupChecks(props("dev", "http://localhost", true, true), "development", "janus", false).check();
    }

    @Test
    void reviewRecommendationsExplainThemselves() {
        Instant old = Instant.now().minus(Duration.ofDays(200));
        List<String> r1 = new ArrayList<>();
        assertThat(Certifications.recommend("ACTIVE", "MANUAL", old, null, null, List.of(), r1)).isEqualTo("REVOKE");
        assertThat(r1).containsExactly("Never used in 90+ days");
        List<String> r2 = new ArrayList<>();
        assertThat(Certifications.recommend("ACTIVE", "BIRTHRIGHT", old, Instant.now(), null, List.of(), r2)).isEqualTo("KEEP");
        assertThat(r2).containsExactly("Birthright access for their role", "Used today");
        List<String> r3 = new ArrayList<>();
        assertThat(Certifications.recommend("SUSPENDED", "REQUEST", Instant.now(), Instant.now(), LocalDate.now().minusDays(1), List.of("Payouts"), r3))
                .isEqualTo("REVOKE");
        assertThat(r3).hasSize(3);
    }
}
