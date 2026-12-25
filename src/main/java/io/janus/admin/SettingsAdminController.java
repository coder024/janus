package io.janus.admin;

import io.janus.auth.CurrentUser;
import io.janus.common.ApiException;
import io.janus.common.Audit;
import io.janus.common.Crypto;
import io.janus.common.JanusProperties;
import io.janus.oidc.SigningKeys;
import io.janus.scim.Provisioner;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Signing keys, SCIM tokens for inbound provisioning, and the outbound provisioning queue. */
@RestController
@RequestMapping("/api/admin")
public class SettingsAdminController {

    private final SigningKeys keys;
    private final Provisioner provisioner;
    private final JdbcClient db;
    private final Audit audit;
    private final CurrentUser me;
    private final JanusProperties props;

    public SettingsAdminController(SigningKeys keys, Provisioner provisioner, JdbcClient db, Audit audit, CurrentUser me, JanusProperties props) {
        this.keys = keys;
        this.provisioner = provisioner;
        this.db = db;
        this.audit = audit;
        this.me = me;
        this.props = props;
    }

    @GetMapping("/signing-keys")
    public List<SigningKeys.KeyInfo> signingKeys() {
        return keys.list();
    }

    @PostMapping("/signing-keys/rotate")
    public Map<String, Object> rotate() {
        return Map.of("kid", keys.rotate(me.actor()));
    }

    @PostMapping("/signing-keys/retire-previous")
    public Map<String, Object> retire() {
        keys.retirePrevious(me.actor());
        return Map.of("retired", true);
    }

    public record ScimToken(UUID id, String name, String prefix, Instant createdAt, Instant lastUsedAt, Instant revokedAt) {}

    @GetMapping("/scim-tokens")
    public Map<String, Object> scimTokens() {
        List<ScimToken> tokens = db.sql("SELECT id, name, prefix, created_at, last_used_at, revoked_at FROM scim_tokens ORDER BY created_at DESC")
                .query((rs, i) -> new ScimToken(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3), rs.getTimestamp(4).toInstant(),
                        rs.getTimestamp(5) == null ? null : rs.getTimestamp(5).toInstant(),
                        rs.getTimestamp(6) == null ? null : rs.getTimestamp(6).toInstant())).list();
        return Map.of("tokens", tokens, "baseUrl", props.issuer().replaceAll("/+$", "") + "/scim/v2");
    }

    public record CreateToken(@NotBlank @Size(max = 100) String name) {}

    /** Creates a SCIM bearer token. The token is returned once; only its hash is stored. */
    @PostMapping("/scim-tokens")
    @Transactional
    public Map<String, Object> createToken(@Valid @RequestBody CreateToken b) {
        String token = "ghscim_" + Crypto.randomToken(32);
        UUID id = UUID.randomUUID();
        db.sql("INSERT INTO scim_tokens (id, name, token_hash, prefix, created_by) VALUES (?, ?, ?, ?, ?)")
                .params(id, b.name().strip(), Crypto.sha256Hex(token), token.substring(0, 12), me.id()).update();
        audit.record(me.actor(), "scim_token.created", "scim_token", id, b.name());
        return Map.of("id", id, "token", token);
    }

    @DeleteMapping("/scim-tokens/{id}")
    @Transactional
    public Map<String, Object> revokeToken(@PathVariable UUID id) {
        int n = db.sql("UPDATE scim_tokens SET revoked_at = now() WHERE id = ? AND revoked_at IS NULL").param(id).update();
        if (n == 0) throw ApiException.notFound("Active SCIM token");
        audit.record(me.actor(), "scim_token.revoked", "scim_token", id, null);
        return Map.of("revoked", true);
    }

    @GetMapping("/provisioning/jobs")
    public List<Provisioner.JobView> jobs(@RequestParam(required = false) String status) {
        return provisioner.recent(status == null || status.isBlank() ? null : status);
    }

    @PostMapping("/provisioning/retry")
    public Map<String, Object> retryAll() {
        return Map.of("requeued", provisioner.retryFailed(null));
    }
}
