package io.janus.common;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

@ConfigurationProperties("janus")
public record JanusProperties(
        String issuer,
        String encryptionKey,
        Tokens tokens,
        Session session,
        Admin admin,
        boolean demoSeed,
        String demoPassword,
        Provisioning provisioning,
        Mail mail,
        String orgName) {

    /** SMTP for activation links, password resets and notifications. Email is off when host is empty. */
    public record Mail(String host, int port, String username, String password, String from, boolean starttls) {
        public boolean enabled() { return host != null && !host.isBlank(); }
    }

    public record Tokens(Duration accessToken, Duration refreshToken) {}

    public record Session(Duration idleTimeout, int maxFailedSignIns) {}

    /** Optional first administrator, created at startup when no identity with that username exists. */
    public record Admin(String username, String password, String name) {}

    public record Provisioning(boolean enabled, Duration interval, int maxAttempts, boolean allowHttp) {}
}
