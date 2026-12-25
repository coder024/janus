package io.janus.admin;

import io.janus.auth.CurrentUser;
import io.janus.catalog.Catalog;
import io.janus.catalog.Grants;
import io.janus.common.JanusProperties;
import io.janus.identity.Directory;
import io.janus.oidc.Clients;
import io.janus.scim.Provisioner;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/admin")
public class CatalogAdminController {

    private final Catalog catalog;
    private final Grants grants;
    private final Clients clients;
    private final Directory directory;
    private final Provisioner provisioner;
    private final CurrentUser me;
    private final JanusProperties props;
    private final JdbcClient db;
    private final io.janus.saml.Saml saml;

    public CatalogAdminController(Catalog catalog, Grants grants, Clients clients, Directory directory, Provisioner provisioner,
                                  CurrentUser me, JanusProperties props, JdbcClient db, io.janus.saml.Saml saml) {
        this.saml = saml;
        this.catalog = catalog;
        this.grants = grants;
        this.clients = clients;
        this.directory = directory;
        this.provisioner = provisioner;
        this.me = me;
        this.props = props;
        this.db = db;
    }

    // ------------------------------------------------------------------ applications
    @GetMapping("/applications")
    public List<Catalog.Application> applications() {
        return catalog.applications();
    }

    public record AppDetail(Catalog.Application app, Clients.ClientView client, List<Catalog.Entitlement> entitlements,
                            List<Grants.Grant> assignments, Map<String, Object> endpoints,
                            io.janus.saml.Saml.ServiceProvider saml) {}

    @GetMapping("/applications/{id}")
    public AppDetail application(@PathVariable UUID id) {
        Catalog.Application app = catalog.app(id);
        String iss = props.issuer().replaceAll("/+$", "");
        return new AppDetail(app, clients.view(app.clientId()), catalog.entitlementsOf(id), grants.activeForApp(id),
                Map.of("issuer", iss, "discovery", iss + "/.well-known/openid-configuration", "authorize", iss + "/oauth2/authorize",
                        "token", iss + "/oauth2/token", "userinfo", iss + "/userinfo", "jwks", iss + "/oauth2/jwks",
                        "samlMetadata", iss + "/saml2/metadata", "samlSso", iss + "/saml2/sso", "samlIdpInitiated", iss + "/saml2/idp/" + id),
                saml.sp(id).orElse(null));
    }

    public record CreateApp(@NotBlank String name, String description, UUID ownerId, String launchUrl, String sensitivity) {}

    @PostMapping("/applications")
    public Catalog.Application create(@Valid @RequestBody CreateApp b) {
        return catalog.createApp(b.name(), b.description(), b.ownerId(), b.launchUrl(), b.sensitivity(), me.actor());
    }

    @PatchMapping("/applications/{id}")
    public Catalog.Application update(@PathVariable UUID id, @RequestBody CreateApp b) {
        return catalog.updateApp(id, b.description(), b.ownerId(), b.launchUrl(), b.sensitivity(), me.actor());
    }

    public record RegisterClient(boolean confidential, @NotNull List<String> redirectUris, List<String> postLogoutRedirectUris) {}

    @PostMapping("/applications/{id}/client")
    public Clients.Created registerClient(@PathVariable UUID id, @Valid @RequestBody RegisterClient b) {
        return clients.register(id, b.confidential(), b.redirectUris(), b.postLogoutRedirectUris(), me.actor());
    }

    @PutMapping("/applications/{id}/client")
    public Clients.ClientView updateClient(@PathVariable UUID id, @Valid @RequestBody RegisterClient b) {
        return clients.updateRedirects(id, b.redirectUris(), b.postLogoutRedirectUris(), me.actor());
    }

    @PostMapping("/applications/{id}/client/secret")
    public Map<String, String> rotateSecret(@PathVariable UUID id) {
        return Map.of("clientSecret", clients.rotateSecret(id, me.actor()));
    }

    public record Provisioning(String scimBaseUrl, String scimToken, boolean enabled) {}

    @PutMapping("/applications/{id}/provisioning")
    public Catalog.Application provisioning(@PathVariable UUID id, @RequestBody Provisioning b) {
        Catalog.Application app = catalog.configureProvisioning(id, b.scimBaseUrl(), blank(b.scimToken()), b.enabled(),
                props.provisioning().allowHttp(), me.actor());
        if (b.enabled()) grants.activeForApp(id).stream().map(Grants.Grant::identityId).distinct().forEach(i -> grants.queueProvisioning(id, i));
        return app;
    }

    @PostMapping("/applications/{id}/provisioning/retry")
    public Map<String, Object> retry(@PathVariable UUID id) {
        return Map.of("requeued", provisioner.retryFailed(id));
    }

    // ------------------------------------------------------------------ entitlements
    @GetMapping("/entitlements")
    public List<Catalog.Entitlement> entitlements() {
        return catalog.entitlements();
    }

    public record CreateEntitlement(@NotBlank String value, String name, String description, String risk, Boolean requestable,
                                    String approval, Integer maxDays) {}

    @PostMapping("/applications/{id}/entitlements")
    public Catalog.Entitlement createEntitlement(@PathVariable UUID id, @Valid @RequestBody CreateEntitlement b) {
        return catalog.createEntitlement(id, b.value(), b.name(), b.description(), b.risk(), b.requestable() == null || b.requestable(),
                b.approval(), b.maxDays(), me.actor());
    }

    // ------------------------------------------------------------------ groups
    @GetMapping("/groups")
    public List<Directory.Group> groups() {
        return directory.groups();
    }

    public record CreateGroup(@NotBlank String name, String description) {}

    @PostMapping("/groups")
    public Directory.Group createGroup(@Valid @RequestBody CreateGroup b) {
        return directory.createGroup(b.name(), b.description(), "MANUAL", null, me.actor());
    }

    @GetMapping("/groups/{id}/members")
    public List<Map<String, Object>> members(@PathVariable UUID id) {
        return db.sql("""
                SELECT i.id, i.display_name, i.username, i.status FROM identities i JOIN group_members m ON m.identity_id = i.id
                 WHERE m.group_id = ? ORDER BY i.display_name
                """).param(id).query((rs, n) -> Map.<String, Object>of("id", rs.getObject(1, UUID.class), "displayName", rs.getString(2),
                "username", rs.getString(3), "status", rs.getString(4))).list();
    }

    public record Member(@NotNull UUID identityId) {}

    @PostMapping("/groups/{id}/members")
    public Map<String, Object> addMember(@PathVariable UUID id, @Valid @RequestBody Member b) {
        directory.get(b.identityId());
        return Map.of("added", directory.addMember(id, b.identityId(), me.actor()));
    }

    @DeleteMapping("/groups/{id}/members/{identityId}")
    public Map<String, Object> removeMember(@PathVariable UUID id, @PathVariable UUID identityId) {
        return Map.of("removed", directory.removeMember(id, identityId, me.actor()));
    }

    @DeleteMapping("/groups/{id}")
    public Map<String, Object> deleteGroup(@PathVariable UUID id) {
        directory.deleteGroup(id, me.actor());
        return Map.of("deleted", true);
    }

    private static String blank(String s) {
        return s == null || s.isBlank() ? null : s;
    }
}
