package io.janus.common;

import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/** Settings that are fine on a laptop and dangerous anywhere else. With JANUS_ENV=production they stop startup. */
@Component
public class StartupChecks {

    private static final Logger log = LoggerFactory.getLogger(StartupChecks.class);

    private final JanusProperties props;
    private final String env;
    private final String dbPassword;
    private final boolean secureCookies;
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private io.janus.threat.SecurityProperties security;

    public StartupChecks(JanusProperties props, @Value("${JANUS_ENV:development}") String env,
                         @Value("${spring.datasource.password:}") String dbPassword,
                         @Value("${server.servlet.session.cookie.secure:false}") boolean secureCookies) {
        this.props = props;
        this.env = env;
        this.dbPassword = dbPassword;
        this.secureCookies = secureCookies;
    }

    @PostConstruct
    void check() {
        List<String> problems = problems();
        if (problems.isEmpty()) return;
        if ("production".equalsIgnoreCase(env)) {
            throw new IllegalStateException("Refusing to start with JANUS_ENV=production: " + String.join("; ", problems));
        }
        problems.forEach(p -> log.warn("Not safe for production: {}", p));
    }

    public List<String> problems() {
        List<String> out = new ArrayList<>();
        if (!strongKey(props.encryptionKey())) out.add("JANUS_ENCRYPTION_KEY must be 32 random bytes, base64 (openssl rand -base64 32)");
        if (props.issuer() == null || !props.issuer().startsWith("https://")) out.add("JANUS_ISSUER must be an https:// URL");
        if (!secureCookies) out.add("JANUS_SECURE_COOKIES must be true so session cookies are only sent over HTTPS");
        if (props.demoSeed()) out.add("JANUS_DEMO_SEED=true creates demo people with a shared password");
        if ("janus".equals(dbPassword)) out.add("JANUS_DB_PASSWORD is the development default");
        if (props.provisioning().allowHttp()) out.add("JANUS_PROVISIONING_ALLOW_HTTP=true sends SCIM tokens without TLS");
        if (security != null && security.allowHttp()) out.add("JANUS_SECURITY_ALLOW_HTTP=true sends security events and signals without TLS");
        if (props.mail() != null && "log".equals(props.mail().host())) out.add("JANUS_SMTP_HOST=log writes activation and reset links to the server log");
        return out;
    }

    static boolean strongKey(String key) {
        if (key == null) return false;
        try {
            return Base64.getDecoder().decode(key).length == 32;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }
}
