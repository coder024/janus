package io.janus.admin;

import io.janus.auth.CurrentUser;
import io.janus.auth.Mfa;
import io.janus.auth.Totp;
import io.janus.catalog.Catalog;
import io.janus.catalog.Grants;
import io.janus.common.ApiException;
import io.janus.governance.Certifications;
import io.janus.governance.Requests;
import io.janus.identity.Directory;
import io.janus.identity.Identity;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;
import java.util.UUID;

/** "My Access": your apps, your access, requests, approvals waiting for you, reviews, your team, your security settings. */
@RestController
@RequestMapping("/api/me")
public class MeController {

    private final io.janus.saml.Saml saml;

    private final CurrentUser me;
    private final Directory directory;
    private final Catalog catalog;
    private final Grants grants;
    private final Requests requests;
    private final Certifications certifications;
    private final Mfa mfa;
    private final JdbcClient db;

    public MeController(CurrentUser me, Directory directory, Catalog catalog, Grants grants, Requests requests,
                        Certifications certifications, Mfa mfa, JdbcClient db, io.janus.saml.Saml saml) {
        this.saml = saml;
        this.me = me;
        this.directory = directory;
        this.catalog = catalog;
        this.grants = grants;
        this.requests = requests;
        this.certifications = certifications;
        this.mfa = mfa;
        this.db = db;
    }

    public record App(UUID id, String name, String description, String launchUrl, List<String> roles) {}

    public record Home(Identity identity, String managerName, List<App> apps, List<Grants.Grant> access, long approvalsWaiting,
                       long reviewsWaiting, long pendingRequests) {}

    @GetMapping
    public Home home() {
        Identity i = me.identity();
        List<Grants.Grant> access = grants.activeFor(i.id());
        Map<UUID, List<Grants.Grant>> byApp = new java.util.LinkedHashMap<>();
        access.forEach(g -> byApp.computeIfAbsent(g.appId(), k -> new java.util.ArrayList<>()).add(g));
        List<App> apps = byApp.entrySet().stream().map(e -> {
            Catalog.Application a = catalog.app(e.getKey());
            // SAML apps without their own start page open with IdP-initiated sign-in.
            String launch = a.launchUrl() == null && saml.sp(a.id()).isPresent() ? "/saml2/idp/" + a.id() : a.launchUrl();
            return new App(a.id(), a.name(), a.description(), launch, e.getValue().stream().map(Grants.Grant::entitlementName).toList());
        }).toList();
        String manager = i.managerId() == null ? null : directory.find(i.managerId()).map(Identity::displayName).orElse(null);
        long pending = requests.mine(i.id()).stream().filter(r -> "PENDING".equals(r.status())).count();
        return new Home(i, manager, apps, access, requests.waitingOn(i.id()).size(),
                certifications.forReviewer(i.id()).stream().filter(x -> x.decision() == null).count(), pending);
    }

    /** Entitlements this person (or one of their reports) can ask for. */
    @GetMapping("/catalog")
    public List<Catalog.Entitlement> requestable() {
        return catalog.entitlements().stream().filter(Catalog.Entitlement::requestable).toList();
    }

    @GetMapping("/requests")
    public List<Requests.Request> myRequests() {
        return requests.mine(me.id());
    }

    public record NewRequest(UUID beneficiaryId, @NotNull UUID entitlementId, @NotBlank String justification, Integer durationDays) {}

    @PostMapping("/requests")
    public Requests.Request request(@Valid @RequestBody NewRequest b) {
        UUID self = me.id();
        return requests.create(self, b.beneficiaryId() == null ? self : b.beneficiaryId(), b.entitlementId(), b.justification(), b.durationDays());
    }

    @PostMapping("/requests/{id}/cancel")
    public Requests.Request cancel(@PathVariable UUID id) {
        return requests.cancel(id, me.id());
    }

    @GetMapping("/approvals")
    public List<Requests.Request> approvals() {
        return requests.waitingOn(me.id());
    }

    public record Decision(boolean approve, String comment) {}

    @PostMapping("/approvals/{requestId}")
    public Requests.Request decide(@PathVariable UUID requestId, @RequestBody Decision b) {
        return requests.decide(requestId, me.id(), b.approve(), b.comment());
    }

    @GetMapping("/reviews")
    public List<Certifications.Item> reviews() {
        return certifications.forReviewer(me.id());
    }

    public record ReviewDecision(@NotBlank String decision, String comment) {}

    @PostMapping("/reviews/{itemId}")
    public Certifications.Item review(@PathVariable UUID itemId, @Valid @RequestBody ReviewDecision b) {
        return certifications.decide(itemId, me.id(), b.decision(), b.comment());
    }

    public record TeamMember(Identity identity, List<Grants.Grant> access) {}

    @GetMapping("/team")
    public List<TeamMember> team() {
        return directory.directReports(me.id()).stream().map(r -> new TeamMember(r, grants.activeFor(r.id()))).toList();
    }

    // ------------------------------------------------------------------ security
    public record ChangePassword(@NotBlank String currentPassword, @NotBlank String newPassword) {}

    @PostMapping("/password")
    public Map<String, Object> changePassword(@Valid @RequestBody ChangePassword b) {
        Identity i = me.identity();
        if (!directory.checkPassword(i.id(), b.currentPassword())) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS", "Your current password is incorrect");
        }
        directory.setPassword(i.id(), b.newPassword(), me.actor());
        return Map.of("changed", true);
    }

    private static final String ENROLL = "janus.meEnroll";

    @PostMapping("/mfa/enroll")
    public Map<String, Object> startEnroll(HttpServletRequest req) {
        Identity i = me.identity();
        String secret = Totp.newSecret();
        req.getSession().setAttribute(ENROLL, secret);
        return Map.of("secret", secret, "uri", Totp.uri("Janus", i.username(), secret), "account", i.username());
    }

    public record Code(@NotBlank String code) {}

    @PostMapping("/mfa/enroll/verify")
    public Map<String, Object> finishEnroll(@Valid @RequestBody Code b, HttpServletRequest req) {
        Identity i = me.identity();
        String secret = (String) req.getSession().getAttribute(ENROLL);
        if (secret == null) throw ApiException.badRequest("NO_ENROLLMENT", "Start again");
        if (i.mfaEnrolled()) throw ApiException.conflict("ALREADY_ENROLLED", "You already have an authenticator. Ask an administrator to reset it.");
        if (!mfa.enroll(i.id(), i.username(), secret, b.code(), me.actor())) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_CODE", "That code didn't match. Check the time on your phone and try again.");
        }
        req.getSession().removeAttribute(ENROLL);
        return Map.of("enrolled", true);
    }

    @GetMapping("/sign-ins")
    public List<Map<String, Object>> mySignIns() {
        return db.sql("""
                SELECT s.at, s.result, s.ip, a.name, s.reason FROM sign_in_events s LEFT JOIN applications a ON a.client_id = s.client_id
                 WHERE s.identity_id = ? ORDER BY s.at DESC LIMIT 20
                """).param(me.id()).query((rs, i) -> {
            Map<String, Object> m = new java.util.LinkedHashMap<>();
            m.put("at", rs.getTimestamp(1).toInstant());
            m.put("result", rs.getString(2));
            m.put("ip", rs.getString(3));
            m.put("app", rs.getString(4) == null ? "Janus" : rs.getString(4));
            m.put("reason", rs.getString(5));
            return m;
        }).list();
    }
}
