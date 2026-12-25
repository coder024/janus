package io.janus.threat;

import io.janus.access.ConditionalAccess;
import io.janus.common.ApiException;
import io.janus.common.Audit;
import io.janus.common.Audit.Actor;
import io.janus.common.Net;
import io.janus.identity.Directory;
import io.janus.identity.Identity;
import io.janus.lifecycle.Lifecycle;
import io.janus.workload.Workloads;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.json.JsonMapper;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Security incidents: alerts about the same person, workload, IP address or account are grouped into one open
 * incident; analysts triage it, contain it with response actions, and resolve it with a verdict. Every step is
 * kept on the incident's timeline and in the audit trail.
 *
 * Open incidents also raise the person's risk, which Conditional Access reads at every sign-in (Zero Trust:
 * access is re-evaluated continuously, not granted once), and which is sent to connected apps as a CAEP signal.
 */
@Service
public class Incidents {

    public static final List<String> SEVERITIES = List.of("LOW", "MEDIUM", "HIGH", "CRITICAL");
    public static final Set<String> ACTIONS = Set.of("REVOKE_SESSIONS", "SUSPEND_IDENTITY", "BLOCK_IP", "SUSPEND_WORKLOAD");
    public static final Actor AUTOMATION = Actor.of("Janus automated response");
    static final Duration BLOCK_FOR = Duration.ofHours(24);

    /** Time to acknowledge, by severity. */
    public static Duration ackTarget(String severity) {
        return switch (severity) {
            case "CRITICAL" -> Duration.ofMinutes(15);
            case "HIGH" -> Duration.ofHours(1);
            case "MEDIUM" -> Duration.ofHours(4);
            default -> Duration.ofHours(24);
        };
    }

    public record Hit(String ruleKey, String subjectType, String subjectKey, String subjectName, UUID identityId, UUID workloadId,
                      String ip, String summary, Map<String, Object> evidence) {}

    public record Incident(UUID id, long number, String title, String severity, String status, String resolution, String subjectType,
                           String subjectKey, String subjectName, UUID identityId, UUID workloadId, UUID assigneeId, String assigneeName,
                           Instant openedAt, Instant lastAlertAt, Instant acknowledgedAt, Instant containedAt, Instant resolvedAt,
                           int alerts, List<String> rules, List<String> techniques, Instant ackDueAt, boolean overdue) {}

    public record Alert(UUID id, String ruleKey, String ruleName, String severity, UUID incidentId, long incidentNumber, String subjectType,
                        String subjectName, String ip, String summary, Object evidence, String mitreTechnique, String mitreName,
                        String mitreTactic, Instant at) {}

    public record TimelineEvent(long id, String kind, String actor, String text, Object details, Instant at) {}

    public record Detail(Incident incident, List<Alert> alerts, List<TimelineEvent> timeline, Map<String, Object> subject,
                         List<String> availableActions, String blockableIp) {}

    private final JdbcClient db;
    private final JsonMapper json;
    private final Audit audit;
    private final Directory directory;
    private final Lifecycle lifecycle;
    private final Workloads workloads;
    private final Signals signals;
    private final ConditionalAccess ca;

    public Incidents(JdbcClient db, JsonMapper json, Audit audit, Directory directory, Lifecycle lifecycle, Workloads workloads,
                     Signals signals, ConditionalAccess ca) {
        this.db = db;
        this.json = json;
        this.audit = audit;
        this.directory = directory;
        this.lifecycle = lifecycle;
        this.workloads = workloads;
        this.signals = signals;
        this.ca = ca;
    }

    // ================================================================== raising alerts
    /**
     * Records an alert, joining the subject's open incident or opening one, and runs the rule's automatic
     * response. Returns the incident.
     */
    @Transactional
    public Incident raise(Detections.Rule rule, Hit hit) {
        String riskBefore = hit.identityId() == null ? null : identityRisk(hit.identityId()).level();
        String find = "SELECT id FROM incidents WHERE subject_type = ? AND subject_key = ? AND status <> 'RESOLVED' FOR UPDATE";
        UUID incidentId = db.sql(find).params(hit.subjectType(), hit.subjectKey()).query(UUID.class).optional().orElse(null);
        if (incidentId == null) {
            // Only insert when there's no open one, so incident numbers don't skip; ON CONFLICT covers a race with another instance.
            db.sql("""
                    INSERT INTO incidents (id, title, severity, subject_type, subject_key, subject_name, identity_id, workload_id)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (subject_type, subject_key) WHERE status <> 'RESOLVED' DO NOTHING
                    """).params(UUID.randomUUID(), trim(rule.name() + ": " + hit.subjectName(), 300), rule.severity(), hit.subjectType(),
                    hit.subjectKey(), trim(hit.subjectName(), 300), hit.identityId(), hit.workloadId()).update();
            incidentId = db.sql(find).params(hit.subjectType(), hit.subjectKey()).query(UUID.class).single();
        }
        UUID alertId = UUID.randomUUID();
        db.sql("""
                INSERT INTO alerts (id, rule_key, severity, incident_id, subject_type, subject_key, subject_name, ip, summary, evidence)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb)
                """).params(alertId, rule.key(), rule.severity(), incidentId, hit.subjectType(), hit.subjectKey(), trim(hit.subjectName(), 300),
                hit.ip(), trim(hit.summary(), 500), json.writeValueAsString(hit.evidence() == null ? Map.of() : hit.evidence())).update();
        db.sql("""
                UPDATE incidents SET last_alert_at = now(),
                       severity = CASE WHEN array_position(ARRAY['LOW','MEDIUM','HIGH','CRITICAL'], ?) > array_position(ARRAY['LOW','MEDIUM','HIGH','CRITICAL'], severity)
                                       THEN ? ELSE severity END,
                       identity_id = coalesce(identity_id, ?), workload_id = coalesce(workload_id, ?)
                 WHERE id = ?
                """).params(rule.severity(), rule.severity(), hit.identityId(), hit.workloadId(), incidentId).update();
        timeline(incidentId, "ALERT", "detection", rule.name() + ": " + hit.summary(),
                Map.of("alertId", alertId.toString(), "rule", rule.key(), "severity", rule.severity()));

        for (String action : rule.autoResponse()) autoRespond(incidentId, action, hit);

        if (hit.identityId() != null) riskSignal(hit.identityId(), riskBefore);
        return get(incidentId);
    }

    private void autoRespond(UUID incidentId, String action, Hit hit) {
        String skip = switch (action) {
            case "REVOKE_SESSIONS" -> hit.identityId() == null ? "no person to sign out" : null;
            case "SUSPEND_IDENTITY" -> hit.identityId() == null ? "no person to suspend" : suspendBlocker(hit.identityId());
            case "BLOCK_IP" -> hit.ip() == null ? "no IP address" : blockBlocker(hit.ip(), null);
            case "SUSPEND_WORKLOAD" -> hit.workloadId() == null ? "no workload"
                    : "ACTIVE".equals(workloads.get(hit.workloadId()).status()) ? null : "the workload isn't active";
            default -> "unknown action";
        };
        if (skip != null) {
            timeline(incidentId, "ACTION", AUTOMATION.name(), "Skipped automatic " + label(action) + ": " + skip, Map.of("action", action));
            return;
        }
        perform(incidentId, action, hit.ip(), AUTOMATION);
    }

    // ================================================================== response actions
    /** An analyst's response action. callerIp: the analyst's own address, which they can't block. */
    @Transactional
    public Detail act(UUID incidentId, String action, String ip, String callerIp, Actor actor) {
        Incident inc = get(incidentId);
        if (!ACTIONS.contains(action)) throw ApiException.badRequest("UNKNOWN_ACTION", "Unknown action");
        if ("RESOLVED".equals(inc.status())) throw ApiException.conflict("RESOLVED", "This incident is resolved");
        String blocker = switch (action) {
            case "REVOKE_SESSIONS" -> inc.identityId() == null ? "This incident isn't about a person" : null;
            case "SUSPEND_IDENTITY" -> inc.identityId() == null ? "This incident isn't about a person" : suspendBlocker(inc.identityId());
            case "BLOCK_IP" -> {
                String target = ip != null && !ip.isBlank() ? ip.strip() : blockableIp(inc);
                yield target == null ? "Name the IP address to block" : blockBlocker(target, callerIp);
            }
            case "SUSPEND_WORKLOAD" -> inc.workloadId() == null ? "This incident isn't about a workload"
                    : "ACTIVE".equals(workloads.get(inc.workloadId()).status()) ? null : "The workload isn't active";
            default -> null;
        };
        if (blocker != null) throw ApiException.conflict("CANT_" + action, blocker);
        String target = "BLOCK_IP".equals(action) ? (ip != null && !ip.isBlank() ? ip.strip() : blockableIp(inc)) : null;
        String before = inc.identityId() == null ? null : identityRisk(inc.identityId()).level();
        acknowledge(inc, actor);
        perform(incidentId, action, target, actor);
        if (inc.identityId() != null) riskSignal(inc.identityId(), before);
        return detail(incidentId);
    }

    private void perform(UUID incidentId, String action, String ip, Actor actor) {
        Incident inc = get(incidentId);
        String why = "Security incident #" + inc.number() + ": " + inc.title();
        String text;
        switch (action) {
            case "REVOKE_SESSIONS" -> {
                Identity who = directory.get(inc.identityId());
                directory.signOutEverywhere(who.id(), actor);
                text = "Signed " + who.displayName() + " out everywhere and revoked their tokens";
            }
            case "SUSPEND_IDENTITY" -> {
                Identity who = directory.get(inc.identityId());
                lifecycle.suspend(who.id(), why, actor);
                text = "Suspended " + who.displayName() + ": they can't sign in until someone resumes them";
            }
            case "BLOCK_IP" -> {
                db.sql("""
                        INSERT INTO blocked_ips (ip, reason, incident_id, created_by, expires_at) VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT (ip) DO UPDATE SET reason = excluded.reason, incident_id = excluded.incident_id,
                               created_by = excluded.created_by, created_at = now(), expires_at = excluded.expires_at
                        """).params(ip, trim(why, 300), incidentId, actor.name(), Timestamp.from(Instant.now().plus(BLOCK_FOR))).update();
                audit.record(actor, "security.ip_blocked", "ip", ip, ip, Map.of("incident", inc.number(), "hours", BLOCK_FOR.toHours()));
                text = "Blocked " + ip + " for " + BLOCK_FOR.toHours() + " hours at sign-in and the token endpoint";
            }
            case "SUSPEND_WORKLOAD" -> {
                Workloads.Workload w = workloads.suspend(inc.workloadId(), why, actor);
                text = "Suspended " + w.name() + " and revoked its tokens (kill switch)";
            }
            default -> throw new IllegalArgumentException(action);
        }
        timeline(incidentId, "ACTION", actor.name(), text, Map.of("action", action));
        audit.record(actor, "incident.action", "incident", incidentId, "#" + inc.number(), Map.of("action", action, "result", text));
        if (Set.of("NEW", "INVESTIGATING").contains(inc.status())) {
            db.sql("UPDATE incidents SET status = 'CONTAINED', contained_at = coalesce(contained_at, now()) WHERE id = ?").param(incidentId).update();
            timeline(incidentId, "STATUS", actor.name(), "Status: contained", Map.of("status", "CONTAINED"));
        }
    }

    private String suspendBlocker(UUID identityId) {
        Identity who = directory.get(identityId);
        if (!who.active()) return who.displayName() + " is already " + who.status().toLowerCase();
        if ("ADMIN".equals(who.consoleRole()) && directory.adminCount() <= 1) return who.displayName() + " is the only administrator";
        return null;
    }

    /** Why this IP can't be blocked, or null. Never the analyst's own address or a trusted network. */
    private String blockBlocker(String ip, String callerIp) {
        if (!Net.validCidr(ip) || ip.contains("/")) return "\"" + ip + "\" isn't an IP address";
        if (ip.equals(callerIp)) return "That's your own IP address";
        for (ConditionalAccess.Location l : ca.locations()) {
            if (l.trusted() && l.cidrs().stream().anyMatch(c -> Net.inCidr(ip, c))) return ip + " is in the trusted location \"" + l.name() + "\"";
        }
        return null;
    }

    private String blockableIp(Incident inc) {
        if ("IP".equals(inc.subjectType())) return inc.subjectKey();
        return db.sql("SELECT ip FROM alerts WHERE incident_id = ? AND ip IS NOT NULL ORDER BY at DESC LIMIT 1").param(inc.id()).query(String.class).optional().orElse(null);
    }

    @Transactional
    public void unblock(String ip, Actor actor) {
        if (db.sql("DELETE FROM blocked_ips WHERE ip = ?").param(ip).update() == 0) throw ApiException.notFound("Blocked IP");
        audit.record(actor, "security.ip_unblocked", "ip", ip, ip);
    }

    public record Blocked(String ip, String reason, UUID incidentId, Long incidentNumber, String createdBy, Instant createdAt, Instant expiresAt) {}

    public List<Blocked> blocked() {
        return db.sql("""
                SELECT b.ip, b.reason, b.incident_id, i.number, b.created_by, b.created_at, b.expires_at
                  FROM blocked_ips b LEFT JOIN incidents i ON i.id = b.incident_id
                 WHERE b.expires_at IS NULL OR b.expires_at > now() ORDER BY b.created_at DESC
                """).query((rs, n) -> new Blocked(rs.getString(1), rs.getString(2), rs.getObject(3, UUID.class), (Long) rs.getObject(4),
                rs.getString(5), ts(rs, 6), ts(rs, 7))).list();
    }

    // ================================================================== triage
    @Transactional
    public Detail setStatus(UUID id, String status, String resolution, String note, Actor actor) {
        Incident inc = get(id);
        if (!Set.of("INVESTIGATING", "CONTAINED", "RESOLVED").contains(status)) throw ApiException.badRequest("INVALID_STATUS", "Unknown status");
        if ("RESOLVED".equals(inc.status())) throw ApiException.conflict("RESOLVED", "This incident is already resolved");
        String before = inc.identityId() == null ? null : identityRisk(inc.identityId()).level();
        if ("RESOLVED".equals(status)) {
            if (resolution == null || !Set.of("TRUE_POSITIVE", "BENIGN", "FALSE_POSITIVE").contains(resolution)) {
                throw ApiException.badRequest("RESOLUTION_REQUIRED", "Say whether it was a real attack, benign, or a false positive");
            }
            if (note == null || note.isBlank()) throw ApiException.badRequest("NOTE_REQUIRED", "Write what you found and did");
        }
        acknowledge(inc, actor);
        db.sql("""
                UPDATE incidents SET status = ?, resolution = ?,
                       contained_at = CASE WHEN ? = 'CONTAINED' THEN coalesce(contained_at, now()) ELSE contained_at END,
                       resolved_at = CASE WHEN ? = 'RESOLVED' THEN now() ELSE NULL END
                 WHERE id = ?
                """).params(status, "RESOLVED".equals(status) ? resolution : null, status, status, id).update();
        String text = "Status: " + status.toLowerCase() + ("RESOLVED".equals(status) ? " (" + resolution.toLowerCase().replace('_', ' ') + ")" : "");
        timeline(id, "STATUS", actor.name(), text, Map.of("status", status));
        if (note != null && !note.isBlank()) timeline(id, "NOTE", actor.name(), trim(note.strip(), 2000), Map.of());
        audit.record(actor, "incident.status_changed", "incident", id, "#" + inc.number(),
                Map.of("from", inc.status(), "to", status, "resolution", resolution == null ? "" : resolution));
        if (inc.identityId() != null) riskSignal(inc.identityId(), before);
        return detail(id);
    }

    @Transactional
    public Detail assign(UUID id, UUID assigneeId, Actor actor) {
        Incident inc = get(id);
        Identity who = directory.get(assigneeId);
        if (!Set.of("ADMIN", "AUDITOR").contains(who.consoleRole())) throw ApiException.badRequest("NOT_ANALYST", who.displayName() + " doesn't have console access");
        db.sql("UPDATE incidents SET assignee_id = ? WHERE id = ?").params(assigneeId, id).update();
        acknowledge(inc, actor);
        timeline(id, "ASSIGN", actor.name(), "Assigned to " + who.displayName(), Map.of("assignee", assigneeId.toString()));
        audit.record(actor, "incident.assigned", "incident", id, "#" + inc.number(), Map.of("assignee", who.username()));
        return detail(id);
    }

    @Transactional
    public Detail note(UUID id, String text, Actor actor) {
        Incident inc = get(id);
        if (text == null || text.isBlank()) throw ApiException.badRequest("NOTE_REQUIRED", "Write something");
        acknowledge(inc, actor);
        timeline(id, "NOTE", actor.name(), trim(text.strip(), 2000), Map.of());
        return detail(id);
    }

    /** The first time an analyst touches a new incident, it moves to investigating: that's the acknowledgement time. */
    private void acknowledge(Incident inc, Actor actor) {
        if (actor == AUTOMATION || inc.acknowledgedAt() != null) return;
        db.sql("UPDATE incidents SET acknowledged_at = now(), status = CASE WHEN status = 'NEW' THEN 'INVESTIGATING' ELSE status END WHERE id = ?")
                .param(inc.id()).update();
        if ("NEW".equals(inc.status())) timeline(inc.id(), "STATUS", actor.name(), "Status: investigating", Map.of("status", "INVESTIGATING"));
    }

    void timeline(UUID incidentId, String kind, String actor, String text, Map<String, ?> details) {
        db.sql("INSERT INTO incident_events (incident_id, kind, actor, text, details) VALUES (?, ?, ?, ?, ?::jsonb)")
                .params(incidentId, kind, actor, trim(text, 2000), json.writeValueAsString(details)).update();
    }

    // ================================================================== risk
    public record IdentityRisk(String level, String reason, Long incidentNumber) {}

    /** A person's risk from their open incidents: HIGH for high or critical, MEDIUM for medium, else LOW. */
    public IdentityRisk identityRisk(UUID identityId) {
        return db.sql("""
                SELECT severity, number, title FROM incidents WHERE identity_id = ? AND status <> 'RESOLVED'
                 ORDER BY array_position(ARRAY['LOW','MEDIUM','HIGH','CRITICAL'], severity) DESC, opened_at LIMIT 1
                """).param(identityId).query((rs, i) -> {
            String sev = rs.getString(1);
            String level = Set.of("HIGH", "CRITICAL").contains(sev) ? "HIGH" : "MEDIUM".equals(sev) ? "MEDIUM" : "LOW";
            return new IdentityRisk(level, "Open security incident #" + rs.getLong(2) + ": " + rs.getString(3), rs.getLong(2));
        }).optional().orElse(new IdentityRisk("LOW", null, null));
    }

    private void riskSignal(UUID identityId, String before) {
        IdentityRisk now = identityRisk(identityId);
        if (now.level().equals(before)) return;
        directory.find(identityId).ifPresent(i -> signals.riskChanged(i.username(), now.level(), before,
                now.reason() == null ? "No open security incidents" : now.reason()));
    }

    public record RiskyIdentity(UUID id, String displayName, String username, String status, String level, long incidents, String topIncident,
                                Long topIncidentNumber, UUID topIncidentId) {}

    public List<RiskyIdentity> riskyIdentities() {
        return db.sql("""
                SELECT i.id, i.display_name, i.username, i.status, max(array_position(ARRAY['LOW','MEDIUM','HIGH','CRITICAL'], x.severity)) AS lvl,
                       count(*), (array_agg(x.title ORDER BY array_position(ARRAY['LOW','MEDIUM','HIGH','CRITICAL'], x.severity) DESC))[1],
                       (array_agg(x.number ORDER BY array_position(ARRAY['LOW','MEDIUM','HIGH','CRITICAL'], x.severity) DESC))[1],
                       (array_agg(x.id ORDER BY array_position(ARRAY['LOW','MEDIUM','HIGH','CRITICAL'], x.severity) DESC))[1]
                  FROM incidents x JOIN identities i ON i.id = x.identity_id
                 WHERE x.status <> 'RESOLVED' GROUP BY i.id ORDER BY lvl DESC, count(*) DESC, i.display_name LIMIT 50
                """).query((rs, n) -> {
            int lvl = rs.getInt(5);
            String level = lvl >= 3 ? "HIGH" : lvl == 2 ? "MEDIUM" : "LOW";
            return new RiskyIdentity(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3), rs.getString(4), level, rs.getLong(6),
                    rs.getString(7), rs.getLong(8), rs.getObject(9, UUID.class));
        }).list();
    }

    // ================================================================== reading
    static final String SELECT = """
            SELECT x.id, x.number, x.title, x.severity, x.status, x.resolution, x.subject_type, x.subject_key, x.subject_name, x.identity_id,
                   x.workload_id, x.assignee_id, a.display_name, x.opened_at, x.last_alert_at, x.acknowledged_at, x.contained_at, x.resolved_at,
                   (SELECT count(*) FROM alerts l WHERE l.incident_id = x.id),
                   (SELECT coalesce(array_agg(DISTINCT r.name), '{}') FROM alerts l JOIN detection_rules r ON r.key = l.rule_key WHERE l.incident_id = x.id),
                   (SELECT coalesce(array_agg(DISTINCT r.mitre_technique), '{}') FROM alerts l JOIN detection_rules r ON r.key = l.rule_key
                     WHERE l.incident_id = x.id AND r.mitre_technique IS NOT NULL)
              FROM incidents x LEFT JOIN identities a ON a.id = x.assignee_id
            """;

    Incident map(ResultSet rs, int i) throws SQLException {
        String severity = rs.getString(4);
        Instant opened = ts(rs, 14);
        Instant acked = ts(rs, 16);
        Instant due = opened.plus(ackTarget(severity));
        boolean overdue = acked == null && !"RESOLVED".equals(rs.getString(5)) && Instant.now().isAfter(due);
        return new Incident(rs.getObject(1, UUID.class), rs.getLong(2), rs.getString(3), severity, rs.getString(5), rs.getString(6),
                rs.getString(7), rs.getString(8), rs.getString(9), rs.getObject(10, UUID.class), rs.getObject(11, UUID.class),
                rs.getObject(12, UUID.class), rs.getString(13), opened, ts(rs, 15), acked, ts(rs, 17), ts(rs, 18), rs.getInt(19),
                List.of((String[]) rs.getArray(20).getArray()), List.of((String[]) rs.getArray(21).getArray()), due, overdue);
    }

    public Incident get(UUID id) {
        return db.sql(SELECT + " WHERE x.id = ?").param(id).query(this::map).optional().orElseThrow(() -> ApiException.notFound("Incident"));
    }

    public Optional<Incident> byNumber(long number) {
        return db.sql(SELECT + " WHERE x.number = ?").param(number).query(this::map).optional();
    }

    /** status: OPEN (anything not resolved), a single status, or empty for all. */
    public List<Incident> list(String status, String severity, String q, int limit) {
        StringBuilder where = new StringBuilder(" WHERE true");
        List<Object> args = new ArrayList<>();
        if ("OPEN".equals(status)) where.append(" AND x.status <> 'RESOLVED'");
        else if (status != null && !status.isBlank()) { where.append(" AND x.status = ?"); args.add(status); }
        if (severity != null && !severity.isBlank()) { where.append(" AND x.severity = ?"); args.add(severity); }
        if (q != null && !q.isBlank()) {
            where.append(" AND (x.title ILIKE ? OR x.subject_name ILIKE ? OR x.number::text = ?)");
            args.add("%" + q.strip() + "%");
            args.add("%" + q.strip() + "%");
            args.add(q.strip().replace("#", ""));
        }
        args.add(Math.min(Math.max(limit, 1), 500));
        return db.sql(SELECT + where + """
                 ORDER BY (x.status = 'RESOLVED'), array_position(ARRAY['LOW','MEDIUM','HIGH','CRITICAL'], x.severity) DESC, x.last_alert_at DESC LIMIT ?
                """).params(args).query(this::map).list();
    }

    public List<Alert> alerts(UUID incidentId, Integer hours, int limit) {
        return db.sql("""
                SELECT l.id, l.rule_key, r.name, l.severity, l.incident_id, x.number, l.subject_type, l.subject_name, l.ip, l.summary, l.evidence::text,
                       r.mitre_technique, r.mitre_name, r.mitre_tactic, l.at
                  FROM alerts l JOIN detection_rules r ON r.key = l.rule_key JOIN incidents x ON x.id = l.incident_id
                 WHERE (?::uuid IS NULL OR l.incident_id = ?) AND (?::int IS NULL OR l.at > now() - make_interval(hours => ?::int))
                 ORDER BY l.at DESC LIMIT ?
                """).params(incidentId, incidentId, hours, hours, Math.min(Math.max(limit, 1), 1000)).query((rs, i) -> new Alert(
                rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3), rs.getString(4), rs.getObject(5, UUID.class), rs.getLong(6),
                rs.getString(7), rs.getString(8), rs.getString(9), rs.getString(10), json.readValue(rs.getString(11), Object.class),
                rs.getString(12), rs.getString(13), rs.getString(14), ts(rs, 15))).list();
    }

    public List<TimelineEvent> timeline(UUID incidentId) {
        return db.sql("SELECT id, kind, actor, text, details::text, at FROM incident_events WHERE incident_id = ? ORDER BY id")
                .param(incidentId).query((rs, i) -> new TimelineEvent(rs.getLong(1), rs.getString(2), rs.getString(3), rs.getString(4),
                        json.readValue(rs.getString(5), Object.class), ts(rs, 6))).list();
    }

    public Detail detail(UUID id) {
        Incident inc = get(id);
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("type", inc.subjectType());
        subject.put("name", inc.subjectName());
        List<String> actions = new ArrayList<>();
        if (inc.identityId() != null) {
            directory.find(inc.identityId()).ifPresent(p -> {
                subject.put("identityId", p.id());
                subject.put("username", p.username());
                subject.put("displayName", p.displayName());
                subject.put("department", p.department());
                subject.put("title", p.title());
                subject.put("status", p.status());
                subject.put("consoleRole", p.consoleRole());
                subject.put("mfaEnrolled", p.mfaEnrolled());
                subject.put("lastLoginAt", p.lastLoginAt());
            });
            subject.put("risk", identityRisk(inc.identityId()).level());
            actions.add("REVOKE_SESSIONS");
            actions.add("SUSPEND_IDENTITY");
        }
        if (inc.workloadId() != null) {
            Workloads.Workload w = workloads.get(inc.workloadId());
            subject.put("workloadId", w.id());
            subject.put("workloadName", w.name());
            subject.put("kind", w.kind());
            subject.put("owner", w.ownerName());
            subject.put("status", w.status());
            actions.add("SUSPEND_WORKLOAD");
        }
        String ip = blockableIp(inc);
        if (ip != null) {
            subject.put("ip", ip);
            subject.put("ipBlocked", db.sql("SELECT count(*) FROM blocked_ips WHERE ip = ? AND (expires_at IS NULL OR expires_at > now())")
                    .param(ip).query(Long.class).single() > 0);
            actions.add("BLOCK_IP");
        }
        return new Detail(inc, alerts(id, null, 200), timeline(id), subject, "RESOLVED".equals(inc.status()) ? List.of() : actions, ip);
    }

    // ================================================================== SOC overview
    public record Overview(Map<String, Long> openBySeverity, long open, long overdue, long unassigned, Double mttaMinutes, Double mttrHours,
                           long resolved30d, long truePositives30d, long falsePositives30d, List<long[]> alertsByHour, List<Map<String, Object>> topRules,
                           List<Map<String, Object>> tactics, long alerts24h, long blockedIps) {}

    public Overview overview() {
        Map<String, Long> bySev = new LinkedHashMap<>();
        for (String s : List.of("CRITICAL", "HIGH", "MEDIUM", "LOW")) bySev.put(s, 0L);
        db.sql("SELECT severity, count(*) FROM incidents WHERE status <> 'RESOLVED' GROUP BY severity")
                .query((rs, i) -> bySev.put(rs.getString(1), rs.getLong(2))).list();
        long open = bySev.values().stream().mapToLong(Long::longValue).sum();
        long overdue = list("OPEN", null, null, 500).stream().filter(Incident::overdue).count();
        long unassigned = db.sql("SELECT count(*) FROM incidents WHERE status <> 'RESOLVED' AND assignee_id IS NULL").query(Long.class).single();
        var times = db.sql("""
                SELECT avg(extract(epoch FROM acknowledged_at - opened_at)) / 60, avg(extract(epoch FROM resolved_at - opened_at)) FILTER (WHERE resolved_at IS NOT NULL) / 3600,
                       count(*) FILTER (WHERE status = 'RESOLVED'), count(*) FILTER (WHERE resolution = 'TRUE_POSITIVE'),
                       count(*) FILTER (WHERE resolution = 'FALSE_POSITIVE')
                  FROM incidents WHERE opened_at > now() - interval '30 days'
                """).query((rs, i) -> new Object[]{rs.getObject(1), rs.getObject(2), rs.getLong(3), rs.getLong(4), rs.getLong(5)}).single();
        List<long[]> byHour = db.sql("""
                SELECT extract(epoch FROM h)::bigint, count(l.id), count(l.id) FILTER (WHERE l.severity IN ('HIGH', 'CRITICAL'))
                  FROM generate_series(date_trunc('hour', now()) - interval '23 hours', date_trunc('hour', now()), interval '1 hour') h
                  LEFT JOIN alerts l ON date_trunc('hour', l.at) = h GROUP BY h ORDER BY h
                """).query((rs, i) -> new long[]{rs.getLong(1), rs.getLong(2), rs.getLong(3)}).list();
        List<Map<String, Object>> top = db.sql("""
                SELECT r.key, r.name, r.mitre_technique, count(*) FROM alerts l JOIN detection_rules r ON r.key = l.rule_key
                 WHERE l.at > now() - interval '7 days' GROUP BY r.key, r.name, r.mitre_technique ORDER BY count(*) DESC LIMIT 6
                """).query((rs, i) -> Map.<String, Object>of("key", rs.getString(1), "name", rs.getString(2),
                "technique", rs.getString(3) == null ? "" : rs.getString(3), "alerts", rs.getLong(4))).list();
        List<Map<String, Object>> tactics = db.sql("""
                SELECT r.mitre_tactic, count(*) FROM alerts l JOIN detection_rules r ON r.key = l.rule_key
                 WHERE l.at > now() - interval '30 days' AND r.mitre_tactic IS NOT NULL GROUP BY r.mitre_tactic ORDER BY count(*) DESC
                """).query((rs, i) -> Map.<String, Object>of("tactic", rs.getString(1), "alerts", rs.getLong(2))).list();
        long alerts24 = byHour.stream().mapToLong(h -> h[1]).sum();
        return new Overview(bySev, open, overdue, unassigned, times[0] == null ? null : ((Number) times[0]).doubleValue(),
                times[1] == null ? null : ((Number) times[1]).doubleValue(), (long) times[2], (long) times[3], (long) times[4], byHour, top, tactics,
                alerts24, blocked().size());
    }

    static String label(String action) {
        return switch (action) {
            case "REVOKE_SESSIONS" -> "sign-out everywhere";
            case "SUSPEND_IDENTITY" -> "suspension";
            case "BLOCK_IP" -> "IP block";
            case "SUSPEND_WORKLOAD" -> "workload suspension";
            default -> action.toLowerCase();
        };
    }

    static Instant ts(ResultSet rs, int i) throws SQLException {
        Timestamp t = rs.getTimestamp(i);
        return t == null ? null : t.toInstant();
    }

    static String trim(String s, int n) {
        return s == null || s.length() <= n ? s : s.substring(0, n - 1) + "…";
    }
}
