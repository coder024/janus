package io.janus.admin;

import io.janus.auth.CurrentUser;
import io.janus.common.ApiException;
import io.janus.common.JanusProperties;
import io.janus.common.Page;
import io.janus.federation.Federation;
import io.janus.identity.Directory;
import io.janus.mail.Emails;
import io.janus.mail.Mailer;
import io.janus.passkey.Passkeys;
import io.janus.saml.Saml;
import io.janus.saml.SamlKeys;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Sign-in methods: upstream identity providers, SAML, passkeys held by people, and email delivery. */
@RestController
@RequestMapping("/api/admin")
public class SsoAdminController {

    private final Federation federation;
    private final Saml saml;
    private final SamlKeys samlKeys;
    private final Passkeys passkeys;
    private final Directory directory;
    private final Mailer mailer;
    private final Emails emails;
    private final JdbcClient db;
    private final CurrentUser me;
    private final JanusProperties props;

    public SsoAdminController(Federation federation, Saml saml, SamlKeys samlKeys, Passkeys passkeys, Directory directory, Mailer mailer,
                              Emails emails, JdbcClient db, CurrentUser me, JanusProperties props) {
        this.federation = federation;
        this.saml = saml;
        this.samlKeys = samlKeys;
        this.passkeys = passkeys;
        this.directory = directory;
        this.mailer = mailer;
        this.emails = emails;
        this.db = db;
        this.me = me;
        this.props = props;
    }

    // ------------------------------------------------------------------ identity providers
    public record Providers(List<Federation.Provider> providers, String redirectUri) {}

    @GetMapping("/identity-providers")
    public Providers providers() {
        return new Providers(federation.providers(), federation.callbackUrl());
    }

    public record SaveProvider(String name, String kind, String issuer, String clientId, String clientSecret, List<String> domains,
                               boolean trustMfa, Boolean enabled) {}

    @PostMapping("/identity-providers")
    public Federation.Provider createProvider(@RequestBody SaveProvider b) {
        return federation.save(null, b.name(), b.kind(), b.issuer(), b.clientId(), b.clientSecret(), b.domains(), b.trustMfa(),
                b.enabled() == null || b.enabled(), me.actor());
    }

    @PutMapping("/identity-providers/{id}")
    public Federation.Provider updateProvider(@PathVariable UUID id, @RequestBody SaveProvider b) {
        return federation.save(id, b.name(), b.kind(), b.issuer(), b.clientId(), b.clientSecret(), b.domains(), b.trustMfa(),
                b.enabled() == null || b.enabled(), me.actor());
    }

    @DeleteMapping("/identity-providers/{id}")
    public void deleteProvider(@PathVariable UUID id) {
        federation.delete(id, me.actor());
    }

    // ------------------------------------------------------------------ SAML
    public record SamlIdp(String entityId, String ssoUrl, String metadataUrl, String certificateUrl, String certificateId,
                          String sha256Fingerprint, Instant certificateExpires) {}

    @GetMapping("/saml")
    public SamlIdp samlIdp() {
        try {
            var key = samlKeys.active();
            String fp = HexFormat.ofDelimiter(":").withUpperCase().formatHex(MessageDigest.getInstance("SHA-256").digest(key.certificate().getEncoded()));
            return new SamlIdp(saml.entityId(), saml.ssoUrl(), saml.base() + "/saml2/metadata", saml.base() + "/saml2/certificate", key.id(), fp,
                    key.certificate().getNotAfter().toInstant());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @PostMapping("/saml/rotate")
    public SamlIdp rotateSaml() {
        samlKeys.rotate(me.actor());
        return samlIdp();
    }

    public record SamlConfig(String entityId, String acsUrl, String nameIdFormat, String metadataXml) {}

    @PutMapping("/applications/{id}/saml")
    public Saml.ServiceProvider configureSaml(@PathVariable UUID id, @RequestBody SamlConfig b) {
        String entityId = b.entityId(), acs = b.acsUrl();
        if (b.metadataXml() != null && !b.metadataXml().isBlank()) {
            Map<String, String> m = saml.readMetadata(b.metadataXml());
            entityId = m.get("entityId");
            acs = m.get("acsUrl");
        }
        return saml.configure(id, entityId, acs, b.nameIdFormat(), me.actor());
    }

    // ------------------------------------------------------------------ passkeys
    @GetMapping("/identities/{id}/passkeys")
    public List<Passkeys.Passkey> passkeysOf(@PathVariable UUID id) {
        directory.get(id);
        return passkeys.list(id);
    }

    @DeleteMapping("/identities/{id}/passkeys/{credentialId}")
    public void removePasskey(@PathVariable UUID id, @PathVariable String credentialId) {
        var who = directory.get(id);
        if (!passkeys.remove(id, credentialId, me.actor(), who.username())) throw ApiException.notFound("Passkey");
    }

    // ------------------------------------------------------------------ email
    public record EmailRow(long id, String recipient, String template, String subject, String status, String error, Instant at) {}

    public record EmailLog(boolean enabled, String from, Page<EmailRow> page) {}

    @GetMapping("/email-log")
    public EmailLog emailLog(@RequestParam(defaultValue = "0") int page, @RequestParam(defaultValue = "50") int size) {
        int s = Math.min(Math.max(size, 1), 200);
        List<EmailRow> rows = db.sql("""
                SELECT id, to_address, template, subject, status, error, created_at FROM email_log ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?
                """).params(s, Math.max(page, 0) * s).query((rs, i) -> new EmailRow(rs.getLong(1), rs.getString(2), rs.getString(3),
                rs.getString(4), rs.getString(5), rs.getString(6), rs.getTimestamp(7).toInstant())).list();
        long total = db.sql("SELECT count(*) FROM email_log").query(Long.class).single();
        return new EmailLog(mailer.enabled(), props.mail() == null ? null : props.mail().from(), new Page<>(rows, page, s, total));
    }

    @PostMapping("/email-log/test")
    public Map<String, Object> testEmail() {
        if (!mailer.enabled()) throw ApiException.badRequest("EMAIL_OFF", "Email isn't set up. Set JANUS_SMTP_HOST and JANUS_MAIL_FROM.");
        var who = me.identity();
        mailer.send(emails.test(who));
        return Map.of("to", who.username());
    }
}
