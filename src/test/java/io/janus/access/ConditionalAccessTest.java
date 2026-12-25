package io.janus.access;

import io.janus.access.ConditionalAccess.Conditions;
import io.janus.access.ConditionalAccess.Context;
import io.janus.catalog.Catalog;
import io.janus.common.Net;
import io.janus.identity.Identity;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class ConditionalAccessTest {

    static Identity person(String role, String type) {
        return new Identity(UUID.randomUUID(), "a@b.example", "A", null, null, null, "Eng", null, null, type, null, "ACTIVE",
                "MANUAL", null, role, true, false, 0, null, null, null, null);
    }

    static Catalog.Application app(String sensitivity) {
        return new Catalog.Application(UUID.randomUUID(), "App", null, null, null, "c", null, sensitivity, null, false, false, 0);
    }

    static Conditions c(List<UUID> include, List<UUID> exclude, List<String> roles, List<String> types, String apps, List<UUID> appIds,
                        String locations, List<String> risk) {
        return new Conditions(include, exclude, roles, types, apps, appIds, locations, risk);
    }

    @Test
    void emptyConditionsMatchEveryone() {
        Context ctx = new Context(person("USER", "EMPLOYEE"), List.of(), app("NORMAL"), "1.2.3.4", Risk.Level.LOW);
        assertThat(ConditionalAccess.mismatch(c(null, null, null, null, "ALL", null, "ANY", null), ctx, false)).isNull();
    }

    @Test
    void eachConditionNarrowsWhoItAppliesTo() {
        UUID g = UUID.randomUUID();
        Context ctx = new Context(person("USER", "CONTRACTOR"), List.of(g), app("HIGH"), "10.0.0.5", Risk.Level.MEDIUM);
        assertThat(ConditionalAccess.mismatch(c(List.of(UUID.randomUUID()), null, null, null, "ALL", null, "ANY", null), ctx, false))
                .isEqualTo("Not in an included group");
        assertThat(ConditionalAccess.mismatch(c(null, List.of(g), null, null, "ALL", null, "ANY", null), ctx, false)).isEqualTo("In an excluded group");
        assertThat(ConditionalAccess.mismatch(c(null, null, List.of("ADMIN"), null, "ALL", null, "ANY", null), ctx, false)).contains("Console role");
        assertThat(ConditionalAccess.mismatch(c(null, null, null, List.of("CONTRACTOR"), "HIGH_SENSITIVITY", null, "ANY", null), ctx, false)).isNull();
        assertThat(ConditionalAccess.mismatch(c(null, null, null, null, "CONSOLE", null, "ANY", null), ctx, false)).contains("console");
        assertThat(ConditionalAccess.mismatch(c(null, null, null, null, "ALL", null, "UNTRUSTED", null), ctx, true)).contains("trusted");
        assertThat(ConditionalAccess.mismatch(c(null, null, null, null, "ALL", null, "UNTRUSTED", null), ctx, false)).isNull();
        assertThat(ConditionalAccess.mismatch(c(null, null, null, null, "ALL", null, "ANY", List.of("HIGH")), ctx, false)).contains("medium");
    }

    @Test
    void theConsoleIsNotAnApplication() {
        Context console = new Context(person("ADMIN", "EMPLOYEE"), List.of(), null, null, Risk.Level.LOW);
        assertThat(ConditionalAccess.mismatch(c(null, null, List.of("ADMIN"), null, "CONSOLE", null, "ANY", null), console, false)).isNull();
        assertThat(ConditionalAccess.mismatch(c(null, null, null, null, "HIGH_SENSITIVITY", null, "ANY", null), console, false)).isNotNull();
    }

    @Test
    void ipRangesMatchIpv4AndIpv6() {
        assertThat(Net.inCidr("203.0.113.77", "203.0.113.0/24")).isTrue();
        assertThat(Net.inCidr("203.0.114.1", "203.0.113.0/24")).isFalse();
        assertThat(Net.inCidr("10.1.2.3", "10.0.0.0/8")).isTrue();
        assertThat(Net.inCidr("2001:db8::1", "2001:db8::/32")).isTrue();
        assertThat(Net.inCidr("2001:db9::1", "2001:db8::/32")).isFalse();
        assertThat(Net.inCidr("1.2.3.4", "1.2.3.4")).isTrue();
        assertThat(Net.inCidr("1.2.3.4", "2001:db8::/32")).isFalse();
        assertThat(Net.validCidr("203.0.113.0/24")).isTrue();
        assertThat(Net.validCidr("203.0.113.0/33")).isFalse();
        assertThat(Net.validCidr("example.com")).isFalse();
    }
}
