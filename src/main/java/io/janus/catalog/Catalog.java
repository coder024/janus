package io.janus.catalog;

import io.janus.common.ApiException;
import io.janus.common.Audit;
import io.janus.common.Audit.Actor;
import io.janus.common.Crypto;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/** The application catalogue: applications and the entitlements (app roles) each one offers. */
@Service
public class Catalog {

    public record Application(UUID id, String name, String description, UUID ownerId, String ownerName, String clientId,
                              String launchUrl, String sensitivity, String scimBaseUrl, boolean provisioning,
                              boolean hasScimToken, int assigned) {}

    public record Entitlement(UUID id, UUID appId, String appName, String value, String name, String description,
                              String risk, boolean requestable, String approval, Integer maxDays, int holders) {}

    private final JdbcClient db;
    private final Audit audit;
    private final Crypto crypto;

    public Catalog(JdbcClient db, Audit audit, Crypto crypto) {
        this.db = db;
        this.audit = audit;
        this.crypto = crypto;
    }

    private static final String APP_SELECT = """
            SELECT a.id, a.name, a.description, a.owner_id, o.display_name AS owner_name, a.client_id, a.launch_url,
                   a.sensitivity, a.scim_base_url, a.provisioning, a.scim_token IS NOT NULL AS has_token,
                   (SELECT count(DISTINCT g.identity_id) FROM access_grants g JOIN entitlements e ON e.id = g.entitlement_id
                     WHERE e.app_id = a.id AND g.revoked_at IS NULL)::int AS assigned
              FROM applications a LEFT JOIN identities o ON o.id = a.owner_id
            """;

    private static Application mapApp(java.sql.ResultSet rs, int i) throws java.sql.SQLException {
        return new Application(rs.getObject("id", UUID.class), rs.getString("name"), rs.getString("description"),
                rs.getObject("owner_id", UUID.class), rs.getString("owner_name"), rs.getString("client_id"),
                rs.getString("launch_url"), rs.getString("sensitivity"), rs.getString("scim_base_url"),
                rs.getBoolean("provisioning"), rs.getBoolean("has_token"), rs.getInt("assigned"));
    }

    public List<Application> applications() {
        return db.sql(APP_SELECT + " ORDER BY lower(a.name)").query(Catalog::mapApp).list();
    }

    public Application app(UUID id) {
        return db.sql(APP_SELECT + " WHERE a.id = ?").param(id).query(Catalog::mapApp).optional()
                .orElseThrow(() -> ApiException.notFound("Application"));
    }

    public Optional<Application> appByClientId(String clientId) {
        if (clientId == null) return Optional.empty();
        return db.sql(APP_SELECT + " WHERE a.client_id = ?").param(clientId).query(Catalog::mapApp).optional();
    }

    @Transactional
    public Application createApp(String name, String description, UUID ownerId, String launchUrl, String sensitivity, Actor actor) {
        if (name == null || name.isBlank()) throw ApiException.badRequest("NAME_REQUIRED", "An application needs a name");
        UUID id = UUID.randomUUID();
        db.sql("INSERT INTO applications (id, name, description, owner_id, launch_url, sensitivity) VALUES (?, ?, ?, ?, ?, ?)")
                .params(id, name.strip(), description, ownerId, launchUrl, sensitivity == null ? "NORMAL" : sensitivity).update();
        audit.record(actor, "application.created", "application", id, name);
        return app(id);
    }

    @Transactional
    public Application updateApp(UUID id, String description, UUID ownerId, String launchUrl, String sensitivity, Actor actor) {
        Application before = app(id);
        db.sql("""
                UPDATE applications SET description = coalesce(?, description), owner_id = coalesce(?, owner_id),
                       launch_url = coalesce(?, launch_url), sensitivity = coalesce(?, sensitivity) WHERE id = ?
                """).params(description, ownerId, launchUrl, sensitivity, id).update();
        audit.record(actor, "application.updated", "application", id, before.name());
        return app(id);
    }

    public void linkClient(UUID appId, String clientId) {
        db.sql("UPDATE applications SET client_id = ? WHERE id = ?").params(clientId, appId).update();
    }

    /** Points provisioning at a downstream SCIM 2.0 endpoint. The token is encrypted; pass null to keep the current one. */
    @Transactional
    public Application configureProvisioning(UUID id, String baseUrl, String token, boolean enabled, boolean allowHttp, Actor actor) {
        Application app = app(id);
        if (enabled) {
            if (baseUrl == null || !(baseUrl.startsWith("https://") || allowHttp && baseUrl.startsWith("http://"))) {
                throw ApiException.badRequest("INVALID_SCIM_URL", "The SCIM base URL must start with https://");
            }
            if (token == null && !app.hasScimToken()) throw ApiException.badRequest("SCIM_TOKEN_REQUIRED", "Enter the app's SCIM bearer token");
        }
        db.sql("UPDATE applications SET scim_base_url = ?, scim_token = coalesce(?, scim_token), provisioning = ? WHERE id = ?")
                .params(baseUrl == null ? null : baseUrl.replaceAll("/+$", ""), token == null ? null : crypto.encrypt(token), enabled, id).update();
        audit.record(actor, "application.provisioning_configured", "application", id, app.name(), Map.of("enabled", enabled, "url", String.valueOf(baseUrl)));
        return app(id);
    }

    public Optional<String> scimToken(UUID appId) {
        return db.sql("SELECT scim_token FROM applications WHERE id = ?").param(appId).query(String.class).optional().map(crypto::decrypt);
    }

    // ------------------------------------------------------------------ entitlements
    private static final String ENT_SELECT = """
            SELECT e.id, e.app_id, a.name AS app_name, e.value, e.name, e.description, e.risk, e.requestable, e.approval, e.max_days,
                   (SELECT count(*) FROM access_grants g WHERE g.entitlement_id = e.id AND g.revoked_at IS NULL)::int AS holders
              FROM entitlements e JOIN applications a ON a.id = e.app_id
            """;

    private static Entitlement mapEnt(java.sql.ResultSet rs, int i) throws java.sql.SQLException {
        int maxDays = rs.getInt("max_days");
        boolean noMax = rs.wasNull();
        return new Entitlement(rs.getObject("id", UUID.class), rs.getObject("app_id", UUID.class), rs.getString("app_name"),
                rs.getString("value"), rs.getString("name"), rs.getString("description"), rs.getString("risk"),
                rs.getBoolean("requestable"), rs.getString("approval"), noMax ? null : maxDays, rs.getInt("holders"));
    }

    public List<Entitlement> entitlements() {
        return db.sql(ENT_SELECT + " ORDER BY lower(a.name), lower(e.name)").query(Catalog::mapEnt).list();
    }

    public List<Entitlement> entitlementsOf(UUID appId) {
        return db.sql(ENT_SELECT + " WHERE e.app_id = ? ORDER BY lower(e.name)").param(appId).query(Catalog::mapEnt).list();
    }

    public Entitlement entitlement(UUID id) {
        return db.sql(ENT_SELECT + " WHERE e.id = ?").param(id).query(Catalog::mapEnt).optional()
                .orElseThrow(() -> ApiException.notFound("Entitlement"));
    }

    @Transactional
    public Entitlement createEntitlement(UUID appId, String value, String name, String description, String risk,
                                        boolean requestable, String approval, Integer maxDays, Actor actor) {
        Application app = app(appId);
        if (value == null || !value.matches("[a-z0-9][a-z0-9._:-]{0,99}")) {
            throw ApiException.badRequest("INVALID_VALUE", "Use lowercase letters, digits, dots, dashes or colons for the value apps receive");
        }
        UUID id = UUID.randomUUID();
        db.sql("""
                INSERT INTO entitlements (id, app_id, value, name, description, risk, requestable, approval, max_days)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """).params(id, appId, value, name == null || name.isBlank() ? value : name.strip(), description,
                risk == null ? "LOW" : risk, requestable, approval == null ? "MANAGER" : approval, maxDays).update();
        audit.record(actor, "entitlement.created", "entitlement", id, app.name() + " / " + value);
        return entitlement(id);
    }
}
