package io.janus.admin;

import io.janus.access.SignInLog;
import io.janus.auth.CurrentUser;
import io.janus.auth.Mfa;
import io.janus.catalog.Grants;
import io.janus.catalog.Grants.GrantOptions;
import io.janus.common.ApiException;
import io.janus.common.Page;
import io.janus.identity.Directory;
import io.janus.identity.Directory.Attributes;
import io.janus.identity.Identity;
import io.janus.lifecycle.Lifecycle;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/admin/identities")
public class IdentityAdminController {

    private final io.janus.mail.Mailer mailer;

    private final Directory directory;
    private final Lifecycle lifecycle;
    private final Grants grants;
    private final Mfa mfa;
    private final SignInLog signIns;
    private final CurrentUser me;
    private final JdbcClient db;

    public IdentityAdminController(Directory directory, Lifecycle lifecycle, Grants grants, Mfa mfa, SignInLog signIns,
                                   CurrentUser me, JdbcClient db, io.janus.mail.Mailer mailer) {
        this.mailer = mailer;
        this.directory = directory;
        this.lifecycle = lifecycle;
        this.grants = grants;
        this.mfa = mfa;
        this.signIns = signIns;
        this.me = me;
        this.db = db;
    }

    public record Row(UUID id, String username, String displayName, String department, String title, String status,
                      String employeeType, String consoleRole, String source, String managerName, boolean mfaEnrolled,
                      Instant lastLoginAt, int access) {}

    @GetMapping
    public Page<Row> list(@RequestParam(required = false) String q, @RequestParam(required = false) String status,
                          @RequestParam(required = false) String department, @RequestParam(required = false) Integer page,
                          @RequestParam(required = false) Integer size) {
        int sz = Page.clampSize(size), pg = page == null ? 0 : Math.max(0, page);
        StringBuilder where = new StringBuilder(" WHERE true");
        List<Object> args = new ArrayList<>();
        if (q != null && !q.isBlank()) {
            where.append(" AND (i.display_name ILIKE ? OR i.username ILIKE ? OR i.employee_id ILIKE ?)");
            String like = "%" + q.strip() + "%";
            args.add(like); args.add(like); args.add(like);
        }
        if (status != null && !status.isBlank()) { where.append(" AND i.status = ?"); args.add(status); }
        if (department != null && !department.isBlank()) { where.append(" AND i.department = ?"); args.add(department); }
        long total = db.sql("SELECT count(*) FROM identities i" + where).params(args).query(Long.class).single();
        List<Object> pageArgs = new ArrayList<>(args);
        pageArgs.add(sz);
        pageArgs.add(pg * sz);
        List<Row> rows = db.sql("""
                SELECT i.id, i.username, i.display_name, i.department, i.title, i.status, i.employee_type, i.console_role, i.source,
                       m.display_name, i.mfa_secret IS NOT NULL, i.last_login_at,
                       (SELECT count(*) FROM access_grants g WHERE g.identity_id = i.id AND g.revoked_at IS NULL)::int
                  FROM identities i LEFT JOIN identities m ON m.id = i.manager_id""" + where + " ORDER BY lower(i.display_name) LIMIT ? OFFSET ?")
                .params(pageArgs).query((rs, n) -> new Row(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3), rs.getString(4),
                        rs.getString(5), rs.getString(6), rs.getString(7), rs.getString(8), rs.getString(9), rs.getString(10),
                        rs.getBoolean(11), rs.getTimestamp(12) == null ? null : rs.getTimestamp(12).toInstant(), rs.getInt(13))).list();
        return new Page<>(rows, pg, sz, total);
    }

    @GetMapping("/departments")
    public List<String> departments() {
        return db.sql("SELECT DISTINCT department FROM identities WHERE department IS NOT NULL ORDER BY 1").query(String.class).list();
    }

    public record Detail(Identity identity, String managerName, List<Map<String, Object>> directReports, List<String> groups,
                         List<Grants.Grant> access, List<Grants.Grant> removedAccess, List<SignInLog.Event> recentSignIns,
                         List<Map<String, Object>> appAccounts) {}

    @GetMapping("/{id}")
    public Detail get(@PathVariable UUID id) {
        Identity i = directory.get(id);
        String manager = i.managerId() == null ? null : directory.find(i.managerId()).map(Identity::displayName).orElse(null);
        List<Map<String, Object>> reports = directory.directReports(id).stream()
                .map(r -> Map.<String, Object>of("id", r.id(), "displayName", r.displayName(), "title", String.valueOf(r.title()))).toList();
        List<Map<String, Object>> accounts = db.sql("""
                SELECT a.name, acc.remote_id, acc.active, acc.synced_at FROM app_accounts acc JOIN applications a ON a.id = acc.app_id
                 WHERE acc.identity_id = ? ORDER BY a.name
                """).param(id).query((rs, n) -> Map.<String, Object>of("app", rs.getString(1), "remoteId", rs.getString(2),
                "active", rs.getBoolean(3), "syncedAt", rs.getTimestamp(4).toInstant())).list();
        return new Detail(i, manager, reports, directory.groupNamesOf(id), grants.activeFor(id), grants.historyFor(id),
                signIns.search(id, null, null, 0, 15).items(), accounts);
    }

    public record CreateIdentity(@NotBlank String username, String givenName, String familyName, String displayName,
                                 String employeeId, String department, String title, String location, String employeeType,
                                 UUID managerId, LocalDate startDate, LocalDate endDate) {}

    @PostMapping
    public Lifecycle.Joined create(@Valid @RequestBody CreateIdentity b) {
        return lifecycle.join(new Attributes(b.username(), b.displayName(), b.givenName(), b.familyName(), b.employeeId(), b.department(),
                b.title(), b.location(), b.employeeType(), b.managerId(), b.startDate(), b.endDate(), null), "MANUAL", me.actor());
    }

    public record UpdateIdentity(String username, String givenName, String familyName, String displayName, String employeeId,
                                 String department, String title, String location, String employeeType, UUID managerId,
                                 LocalDate startDate, LocalDate endDate) {}

    @PatchMapping("/{id}")
    public Map<String, Object> update(@PathVariable UUID id, @RequestBody UpdateIdentity b) {
        var changed = lifecycle.update(id, new Attributes(b.username(), b.displayName(), b.givenName(), b.familyName(), b.employeeId(),
                b.department(), b.title(), b.location(), b.employeeType(), b.managerId(), b.startDate(), b.endDate(), null), me.actor());
        return Map.of("changed", changed.keySet());
    }

    public record Reason(String reason) {}

    @PostMapping("/{id}/suspend")
    public Identity suspend(@PathVariable UUID id, @RequestBody(required = false) Reason b) {
        guardSelf(id);
        lifecycle.suspend(id, b == null ? null : b.reason(), me.actor());
        return directory.get(id);
    }

    @PostMapping("/{id}/resume")
    public Identity resume(@PathVariable UUID id) {
        lifecycle.resume(id, me.actor());
        return directory.get(id);
    }

    @PostMapping("/{id}/offboard")
    public Lifecycle.Left offboard(@PathVariable UUID id, @RequestBody(required = false) Reason b) {
        guardSelf(id);
        return lifecycle.leave(id, b == null || b.reason() == null ? "Offboarded by an administrator" : b.reason(), me.actor());
    }

    @PostMapping("/{id}/sign-out")
    public Map<String, Object> signOutEverywhere(@PathVariable UUID id) {
        directory.signOutEverywhere(id, me.actor());
        return Map.of("signedOut", true);
    }

    @PostMapping("/{id}/reset-mfa")
    public Map<String, Object> resetMfa(@PathVariable UUID id) {
        Identity i = directory.get(id);
        mfa.reset(id, i.username(), me.actor());
        directory.endSessions(id);
        return Map.of("reset", true);
    }

    @PostMapping("/{id}/activation-link")
    public Map<String, Object> activationLink(@PathVariable UUID id) {
        String link = lifecycle.newActivationLink(id, me.actor());
        // When Janus emailed it, the link only goes to the person: administrators don't need to see it.
        if (mailer.enabled() && !"SERVICE".equals(directory.get(id).employeeType())) {
            return Map.of("emailedTo", directory.get(id).username(), "expiresInDays", Directory.ACTIVATION_TTL.toDays());
        }
        return Map.of("link", link, "expiresInDays", Directory.ACTIVATION_TTL.toDays());
    }

    public record Role(@NotBlank String role) {}

    @PostMapping("/{id}/console-role")
    public Identity consoleRole(@PathVariable UUID id, @Valid @RequestBody Role b) {
        if (id.equals(me.id()) && !"ADMIN".equals(b.role())) throw ApiException.conflict("SELF_DEMOTION", "Ask another administrator to change your role");
        directory.setConsoleRole(id, b.role(), me.actor());
        return directory.get(id);
    }

    public record Assign(@NotNull UUID entitlementId, Instant expiresAt, boolean overrideSod, String reason) {}

    @PostMapping("/{id}/access")
    public Grants.Grant assign(@PathVariable UUID id, @Valid @RequestBody Assign b) {
        if (b.overrideSod() && (b.reason() == null || b.reason().isBlank())) {
            throw ApiException.badRequest("REASON_REQUIRED", "Give a reason to override a separation-of-duties policy");
        }
        return grants.grant(id, b.entitlementId(), new GrantOptions("MANUAL", null, null, b.expiresAt(), b.overrideSod()), me.actor());
    }

    @PostMapping("/{id}/access/{grantId}/revoke")
    public Map<String, Object> revoke(@PathVariable UUID id, @PathVariable UUID grantId, @RequestBody(required = false) Reason b) {
        var g = grants.find(grantId).filter(x -> x.identityId().equals(id)).orElseThrow(() -> ApiException.notFound("Access"));
        boolean done = grants.revoke(g.id(), b == null || b.reason() == null ? "Removed by an administrator" : b.reason(), me.actor());
        return Map.of("revoked", done);
    }

    private void guardSelf(UUID id) {
        if (id.equals(me.id())) throw ApiException.conflict("SELF", "You can't do that to your own account");
    }
}
