package io.janus.admin;

import io.janus.access.SignInLog;
import io.janus.common.Page;
import io.janus.identity.Identity;
import io.janus.lifecycle.Lifecycle;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.json.JsonMapper;

import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** The overview, hygiene reports, the sign-in log and the audit trail. */
@RestController
@RequestMapping("/api/admin")
public class ReportsAdminController {

    private final io.janus.workload.Workloads workloads;

    private final JdbcClient db;
    private final SignInLog signIns;
    private final Lifecycle lifecycle;
    private final JsonMapper json;

    public ReportsAdminController(JdbcClient db, SignInLog signIns, Lifecycle lifecycle, JsonMapper json, io.janus.workload.Workloads workloads) {
        this.workloads = workloads;
        this.db = db;
        this.signIns = signIns;
        this.lifecycle = lifecycle;
        this.json = json;
    }

    public record Day(LocalDate day, long success, long mfaChallenges, long failed, long blocked) {}

    @GetMapping("/overview")
    public Map<String, Object> overview() {
        Map<String, Object> out = new LinkedHashMap<>();
        Map<String, Long> byStatus = new LinkedHashMap<>();
        db.sql("SELECT status, count(*) FROM identities GROUP BY status").query((rs, i) -> byStatus.put(rs.getString(1), rs.getLong(2))).list();
        out.put("identities", byStatus);
        out.put("mfa", db.sql("""
                SELECT count(*) FILTER (WHERE mfa_secret IS NOT NULL OR pk) AS enrolled, count(*) AS active,
                       count(*) FILTER (WHERE console_role = 'ADMIN' AND mfa_secret IS NULL AND NOT pk) AS admins_without,
                       count(*) FILTER (WHERE pk) AS passkeys
                  FROM (SELECT i.*, EXISTS (SELECT 1 FROM webauthn_credentials w WHERE w.identity_id = i.id) AS pk FROM identities i) i
                 WHERE status = 'ACTIVE' AND employee_type <> 'SERVICE'
                """).query((rs, i) -> Map.of("enrolled", rs.getLong(1), "active", rs.getLong(2), "adminsWithout", rs.getLong(3),
                "passkeys", rs.getLong(4))).single());
        // How people get in: first factor of successful sign-ins in the last 14 days ("SSO" reuses a session).
        Map<String, Long> methods = new LinkedHashMap<>();
        db.sql("""
                SELECT coalesce(method, 'PASSWORD'), count(*) FROM sign_in_events
                 WHERE result = 'SUCCESS' AND at > now() - interval '14 days' GROUP BY 1 ORDER BY 2 DESC
                """).query((rs, i) -> methods.put(rs.getString(1), rs.getLong(2))).list();
        out.put("methods14d", methods);
        out.put("workloads", db.sql("""
                SELECT count(*) FILTER (WHERE status = 'ACTIVE'), count(*) FILTER (WHERE status = 'ACTIVE' AND kind = 'AI_AGENT'),
                       count(*) FILTER (WHERE status = 'SUSPENDED'),
                       (SELECT count(*) FROM workload_events WHERE at > now() - interval '24 hours' AND result = 'ISSUED'),
                       (SELECT count(*) FROM workload_events WHERE at > now() - interval '24 hours' AND result = 'DENIED')
                  FROM workloads
                """).query((rs, i) -> Map.of("active", rs.getLong(1), "agents", rs.getLong(2), "suspended", rs.getLong(3),
                "tokens24h", rs.getLong(4), "denied24h", rs.getLong(5))).single());
        out.put("incidents", db.sql("""
                SELECT count(*) FILTER (WHERE severity IN ('HIGH', 'CRITICAL')), count(*) FROM incidents WHERE status <> 'RESOLVED'
                """).query((rs, n) -> Map.of("severe", rs.getLong(1), "open", rs.getLong(2))).single());
        out.put("workloadFindings", workloads.findings().stream().collect(java.util.stream.Collectors.groupingBy(
                io.janus.workload.Workloads.Finding::severity, java.util.stream.Collectors.counting())));
        out.put("topApps14d", db.sql("""
                SELECT a.name, count(*) FILTER (WHERE s.result = 'SUCCESS'), count(*) FILTER (WHERE s.result IN ('BLOCKED','NOT_ASSIGNED','FAILURE','MFA_FAILED'))
                  FROM sign_in_events s JOIN applications a ON a.id = coalesce(s.app_id, (SELECT x.id FROM applications x WHERE x.client_id = s.client_id))
                 WHERE s.at > now() - interval '14 days' GROUP BY a.name ORDER BY 2 DESC LIMIT 6
                """).query((rs, i) -> Map.<String, Object>of("name", rs.getString(1), "success", rs.getLong(2), "failed", rs.getLong(3))).list());
        out.put("signIns24h", db.sql("""
                SELECT count(*) FILTER (WHERE result = 'SUCCESS'), count(*) FILTER (WHERE result IN ('FAILURE','MFA_FAILED')),
                       count(*) FILTER (WHERE result IN ('BLOCKED','NOT_ASSIGNED')), count(*) FILTER (WHERE risk IN ('MEDIUM','HIGH'))
                  FROM sign_in_events WHERE at > now() - interval '24 hours'
                """).query((rs, i) -> Map.of("success", rs.getLong(1), "failed", rs.getLong(2), "blocked", rs.getLong(3), "risky", rs.getLong(4))).single());
        out.put("signInsByDay", db.sql("""
                SELECT d::date,
                       count(s.id) FILTER (WHERE s.result = 'SUCCESS'), count(s.id) FILTER (WHERE s.result = 'MFA_REQUIRED'),
                       count(s.id) FILTER (WHERE s.result IN ('FAILURE','MFA_FAILED')), count(s.id) FILTER (WHERE s.result IN ('BLOCKED','NOT_ASSIGNED'))
                  FROM generate_series((now() AT TIME ZONE 'UTC')::date - 13, (now() AT TIME ZONE 'UTC')::date, interval '1 day') d
                  LEFT JOIN sign_in_events s ON (s.at AT TIME ZONE 'UTC')::date = d::date
                 GROUP BY d ORDER BY d
                """).query((rs, i) -> new Day(rs.getObject(1, LocalDate.class), rs.getLong(2), rs.getLong(3), rs.getLong(4), rs.getLong(5))).list());
        out.put("governance", db.sql("""
                SELECT (SELECT count(*) FROM access_requests WHERE status = 'PENDING'),
                       (SELECT count(*) FROM certification_campaigns WHERE status = 'ACTIVE'),
                       (SELECT count(*) FROM review_items r JOIN certification_campaigns c ON c.id = r.campaign_id WHERE c.status = 'ACTIVE' AND r.decision IS NULL),
                       (SELECT count(*) FROM sod_policies p JOIN access_grants g1 ON g1.entitlement_id = p.entitlement_a AND g1.revoked_at IS NULL
                          JOIN access_grants g2 ON g2.entitlement_id = p.entitlement_b AND g2.revoked_at IS NULL AND g2.identity_id = g1.identity_id),
                       (SELECT count(*) FROM access_grants WHERE revoked_at IS NULL),
                       (SELECT count(*) FROM access_grants WHERE revoked_at IS NULL AND expires_at < now() + interval '7 days'),
                       (SELECT count(*) FROM provisioning_jobs WHERE status = 'FAILED')
                """).query((rs, i) -> Map.of("pendingRequests", rs.getLong(1), "activeCampaigns", rs.getLong(2), "openReviews", rs.getLong(3),
                "sodViolations", rs.getLong(4), "grants", rs.getLong(5), "expiringSoon", rs.getLong(6), "provisioningFailures", rs.getLong(7))).single());
        out.put("dormant", dormant().size());
        out.put("withoutManager", lifecycle.withoutManager().size());
        return out;
    }

    public record DormantRow(UUID id, String displayName, String username, String department, Instant lastLoginAt, Instant createdAt, int access) {}

    /** Active people who haven't signed in for 90 days (or never, 30 days after creation). */
    @GetMapping("/reports/dormant")
    public List<DormantRow> dormant() {
        return db.sql("""
                SELECT i.id, i.display_name, i.username, i.department, i.last_login_at, i.created_at,
                       (SELECT count(*) FROM access_grants g WHERE g.identity_id = i.id AND g.revoked_at IS NULL)::int
                  FROM identities i
                 WHERE i.status = 'ACTIVE' AND i.employee_type <> 'SERVICE'
                   AND (i.last_login_at < now() - interval '90 days' OR (i.last_login_at IS NULL AND i.created_at < now() - interval '30 days'))
                 ORDER BY i.last_login_at NULLS FIRST
                """).query((rs, i) -> new DormantRow(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3), rs.getString(4),
                rs.getTimestamp(5) == null ? null : rs.getTimestamp(5).toInstant(), rs.getTimestamp(6).toInstant(), rs.getInt(7))).list();
    }

    @GetMapping("/reports/without-manager")
    public List<Map<String, Object>> withoutManager() {
        return lifecycle.withoutManager().stream().map(i -> Map.<String, Object>of("id", i.id(), "displayName", i.displayName(),
                "username", i.username(), "department", String.valueOf(i.department()))).toList();
    }

    @GetMapping("/reports/mfa")
    public List<Map<String, Object>> withoutMfa() {
        return db.sql("""
                SELECT id, display_name, username, department, console_role FROM identities
                 WHERE status = 'ACTIVE' AND mfa_secret IS NULL AND employee_type <> 'SERVICE'
                 ORDER BY console_role = 'ADMIN' DESC, display_name
                """).query((rs, i) -> Map.<String, Object>of("id", rs.getObject(1, UUID.class), "displayName", rs.getString(2),
                "username", rs.getString(3), "department", String.valueOf(rs.getString(4)), "consoleRole", rs.getString(5))).list();
    }

    @GetMapping("/sign-ins")
    public Page<SignInLog.Event> signIns(@RequestParam(required = false) UUID identityId, @RequestParam(required = false) String result,
                                         @RequestParam(required = false) String q, @RequestParam(required = false) Integer page,
                                         @RequestParam(required = false) Integer size) {
        return signIns.search(identityId, result, q, page, size);
    }

    public record AuditEvent(long id, String actor, String action, String targetType, String targetId, String targetName,
                             Object details, Instant at) {}

    @GetMapping("/audit")
    public Page<AuditEvent> audit(@RequestParam(required = false) String q, @RequestParam(required = false) String action,
                                  @RequestParam(required = false) String targetId, @RequestParam(required = false) Integer page,
                                  @RequestParam(required = false) Integer size) {
        int sz = Page.clampSize(size), pg = page == null ? 0 : Math.max(0, page);
        StringBuilder where = new StringBuilder(" WHERE true");
        List<Object> args = new ArrayList<>();
        if (q != null && !q.isBlank()) {
            where.append(" AND (actor ILIKE ? OR target_name ILIKE ? OR action ILIKE ?)");
            String like = "%" + q.strip() + "%";
            args.add(like); args.add(like); args.add(like);
        }
        if (action != null && !action.isBlank()) { where.append(" AND action LIKE ?"); args.add(action.strip() + "%"); }
        if (targetId != null && !targetId.isBlank()) { where.append(" AND target_id = ?"); args.add(targetId); }
        long total = db.sql("SELECT count(*) FROM audit_events" + where).params(args).query(Long.class).single();
        List<Object> pageArgs = new ArrayList<>(args);
        pageArgs.add(sz);
        pageArgs.add(pg * sz);
        List<AuditEvent> items = db.sql("SELECT id, actor, action, target_type, target_id, target_name, details::text, at FROM audit_events"
                        + where + " ORDER BY id DESC LIMIT ? OFFSET ?")
                .params(pageArgs).query((rs, i) -> new AuditEvent(rs.getLong(1), rs.getString(2), rs.getString(3), rs.getString(4),
                        rs.getString(5), rs.getString(6), json.readValue(rs.getString(7), Object.class), rs.getTimestamp(8).toInstant())).list();
        return new Page<>(items, pg, sz, total);
    }

    static List<Map<String, Object>> brief(List<Identity> ids) {
        return ids.stream().map(i -> Map.<String, Object>of("id", i.id(), "displayName", i.displayName())).toList();
    }
}
