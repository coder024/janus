package io.janus.threat;

import io.janus.common.ApiException;
import io.janus.common.Audit;
import io.janus.common.Audit.Actor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.json.JsonMapper;

import java.sql.Array;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.DayOfWeek;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Identity threat detection. Each rule is a query over Janus's own records (sign-ins, governance changes,
 * workload tokens) and the events other systems send in (Rampart's vault activity). Rules are deterministic and
 * explainable: every alert carries the evidence that triggered it and the MITRE ATT&CK technique it maps to.
 *
 * A scan runs every 30 seconds. A rule raises at most one alert per subject per window, so re-scanning the
 * same events doesn't repeat alerts.
 */
@Service
public class Detections {

    private static final Logger log = LoggerFactory.getLogger(Detections.class);

    public record Rule(String key, String name, String description, String source, String severity, int threshold, int windowMinutes,
                       String mitreTechnique, String mitreName, String mitreTactic, boolean enabled, List<String> autoResponse,
                       Instant updatedAt, long alerts7d) {}

    /** What threshold means for each rule, for the console. */
    public static final Map<String, String> THRESHOLD_UNITS = Map.ofEntries(
            Map.entry("brute_force", "failed sign-in|failed sign-ins"), Map.entry("password_spray", "account tried|accounts tried"),
            Map.entry("success_after_failures", "failure before the success|failures before the success"), Map.entry("mfa_failures", "MFA failure|MFA failures"),
            Map.entry("impossible_travel", "km/h|km/h"), Map.entry("disabled_account_sign_in", "attempt|attempts"),
            Map.entry("dormant_account", "day without signing in|days without signing in"), Map.entry("privilege_outside_process", "grant|grants"),
            Map.entry("workload_scope_probing", "refused token request|refused token requests"), Map.entry("workload_new_ip", "new address|new addresses"),
            Map.entry("vault_reveal_off_hours", "reveal|reveals"), Map.entry("vault_reveal_while_risky", "reveal|reveals"),
            Map.entry("vault_rotation_failing", "failed rotation|failed rotations"));

    private final JdbcClient db;
    private final JsonMapper json;
    private final Incidents incidents;
    private final SecurityProperties props;
    private final Audit audit;

    public Detections(JdbcClient db, JsonMapper json, Incidents incidents, SecurityProperties props, Audit audit) {
        this.db = db;
        this.json = json;
        this.incidents = incidents;
        this.props = props;
        this.audit = audit;
    }

    // ================================================================== rules
    public List<Rule> rules() {
        return db.sql("""
                SELECT r.key, r.name, r.description, r.source, r.severity, r.threshold, r.window_minutes, r.mitre_technique, r.mitre_name,
                       r.mitre_tactic, r.enabled, r.auto_response, r.updated_at,
                       (SELECT count(*) FROM alerts l WHERE l.rule_key = r.key AND l.at > now() - interval '7 days')
                  FROM detection_rules r ORDER BY array_position(ARRAY['SIGN_IN','GOVERNANCE','WORKLOAD','VAULT'], r.source), r.name
                """).query(this::mapRule).list();
    }

    public Rule rule(String key) {
        return rules().stream().filter(r -> r.key().equals(key)).findFirst().orElseThrow(() -> ApiException.notFound("Detection rule"));
    }

    private Rule mapRule(ResultSet rs, int i) throws SQLException {
        Array arr = rs.getArray(12);
        return new Rule(rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(4), rs.getString(5), rs.getInt(6), rs.getInt(7),
                rs.getString(8), rs.getString(9), rs.getString(10), rs.getBoolean(11), Arrays.asList((String[]) arr.getArray()),
                rs.getTimestamp(13).toInstant(), rs.getLong(14));
    }

    @Transactional
    public Rule update(String key, boolean enabled, String severity, int threshold, int windowMinutes, List<String> autoResponse, Actor actor) {
        Rule before = rule(key);
        if (!Incidents.SEVERITIES.contains(severity)) throw ApiException.badRequest("INVALID_SEVERITY", "Severity is LOW, MEDIUM, HIGH or CRITICAL");
        if (threshold < 1) throw ApiException.badRequest("INVALID_THRESHOLD", "The threshold must be at least 1");
        if (windowMinutes < 1 || windowMinutes > 129600) throw ApiException.badRequest("INVALID_WINDOW", "The window is 1 minute to 90 days");
        List<String> actions = autoResponse == null ? List.of() : autoResponse.stream().distinct().toList();
        for (String a : actions) if (!Incidents.ACTIONS.contains(a)) throw ApiException.badRequest("UNKNOWN_ACTION", "Unknown response action " + a);
        db.sql("""
                UPDATE detection_rules SET enabled = ?, severity = ?, threshold = ?, window_minutes = ?, auto_response = ?, updated_at = now() WHERE key = ?
                """).params(enabled, severity, threshold, windowMinutes, actions.toArray(new String[0]), key).update();
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("enabled", enabled);
        details.put("severity", severity);
        details.put("threshold", threshold);
        details.put("windowMinutes", windowMinutes);
        details.put("autoResponse", actions);
        details.put("before", Map.of("enabled", before.enabled(), "severity", before.severity(), "threshold", before.threshold(),
                "windowMinutes", before.windowMinutes(), "autoResponse", before.autoResponse()));
        audit.record(actor, "detection.updated", "detection_rule", key, before.name(), details);
        return rule(key);
    }

    // ================================================================== scanning
    public record ScanResult(int alerts, Map<String, Integer> byRule) {}

    /** Runs every enabled rule. Each new alert is recorded (and responded to) in its own transaction. */
    public ScanResult scan() {
        Map<String, Integer> byRule = new LinkedHashMap<>();
        int total = 0;
        for (Rule r : rules()) {
            if (!r.enabled()) continue;
            List<Incidents.Hit> hits;
            try {
                hits = find(r);
            } catch (RuntimeException e) {
                log.error("Detection {} failed", r.key(), e);
                continue;
            }
            int n = 0;
            for (Incidents.Hit h : hits) {
                if (recentlyAlerted(r, h.subjectKey())) continue;
                try {
                    incidents.raise(r, h);
                    n++;
                } catch (RuntimeException e) {
                    log.error("Couldn't record a {} alert for {}", r.key(), h.subjectName(), e);
                }
            }
            if (n > 0) byRule.put(r.key(), n);
            total += n;
        }
        if (total > 0) log.info("Detections raised {} alert(s): {}", total, byRule);
        return new ScanResult(total, byRule);
    }

    boolean recentlyAlerted(Rule r, String subjectKey) {
        return db.sql("SELECT count(*) FROM alerts WHERE rule_key = ? AND subject_key = ? AND at > now() - make_interval(mins => ?)")
                .params(r.key(), subjectKey, r.windowMinutes()).query(Long.class).single() > 0;
    }

    List<Incidents.Hit> find(Rule r) {
        return switch (r.key()) {
            case "brute_force" -> bruteForce(r);
            case "password_spray" -> passwordSpray(r);
            case "success_after_failures" -> successAfterFailures(r);
            case "mfa_failures" -> mfaFailures(r);
            case "impossible_travel" -> impossibleTravel(r);
            case "disabled_account_sign_in" -> disabledAccount(r);
            case "dormant_account" -> dormant(r);
            case "privilege_outside_process" -> privilegeOutsideProcess(r);
            case "workload_scope_probing" -> scopeProbing(r);
            case "workload_new_ip" -> workloadNewIp(r);
            case "vault_reveal_off_hours" -> revealOffHours(r);
            case "vault_reveal_while_risky" -> revealWhileRisky(r);
            case "vault_rotation_failing" -> rotationFailing(r);
            default -> List.of();
        };
    }

    /** Failed passwords, including attempts refused because the account was already locked by them. */
    static final String FAILED = "(s.result = 'FAILURE' OR (s.result = 'BLOCKED' AND s.reason = 'Too many failed attempts'))";

    private List<Incidents.Hit> bruteForce(Rule r) {
        return db.sql("""
                SELECT lower(s.username), (array_agg(s.identity_id) FILTER (WHERE s.identity_id IS NOT NULL))[1], max(i.display_name), count(*),
                       array_agg(DISTINCT s.ip) FILTER (WHERE s.ip IS NOT NULL), max(s.at)
                  FROM sign_in_events s LEFT JOIN identities i ON i.id = s.identity_id
                 WHERE""" + " " + FAILED + """
                   AND s.at > now() - make_interval(mins => ?) AND s.username <> '' AND s.username <> '(federated)'
                 GROUP BY lower(s.username) HAVING count(*) >= ?
                """).params(r.windowMinutes(), r.threshold()).query((rs, i) -> {
            UUID id = rs.getObject(2, UUID.class);
            List<String> ips = strings(rs.getArray(5));
            return identityOrAccount(id, rs.getString(1), rs.getString(3), r.key(), ips.size() == 1 ? ips.getFirst() : null,
                    rs.getLong(4) + " wrong passwords for " + rs.getString(1) + " in " + minutes(r.windowMinutes()) + " from " + plural(ips.size(), "address"),
                    Map.of("failures", rs.getLong(4), "ips", ips, "lastAttempt", rs.getTimestamp(6).toInstant().toString()));
        }).list();
    }

    private List<Incidents.Hit> passwordSpray(Rule r) {
        return db.sql("""
                SELECT s.ip, count(DISTINCT lower(s.username)), count(*), (array_agg(DISTINCT lower(s.username)))[1:10],
                       array_agg(DISTINCT s.user_agent) FILTER (WHERE s.user_agent IS NOT NULL), max(s.country)
                  FROM sign_in_events s
                 WHERE""" + " " + FAILED + """
                   AND s.ip IS NOT NULL AND s.at > now() - make_interval(mins => ?)
                 GROUP BY s.ip HAVING count(DISTINCT lower(s.username)) >= ?
                """).params(r.windowMinutes(), r.threshold()).query((rs, i) -> {
            String ip = rs.getString(1);
            Map<String, Object> ev = new LinkedHashMap<>();
            ev.put("accounts", rs.getLong(2));
            ev.put("failures", rs.getLong(3));
            ev.put("sampleAccounts", strings(rs.getArray(4)));
            ev.put("userAgents", strings(rs.getArray(5)));
            if (rs.getString(6) != null) ev.put("country", rs.getString(6));
            return new Incidents.Hit(r.key(), "IP", ip, ip, null, null, ip,
                    rs.getLong(3) + " failed sign-ins across " + rs.getLong(2) + " accounts from " + ip + " in " + minutes(r.windowMinutes()), ev);
        }).list();
    }

    private List<Incidents.Hit> successAfterFailures(Rule r) {
        return db.sql("""
                SELECT s.identity_id, i.display_name, i.username, s.ip, s.at, s.country,
                       (SELECT count(*) FROM sign_in_events f WHERE lower(f.username) = lower(s.username)
                           AND (f.result = 'FAILURE' OR (f.result = 'BLOCKED' AND f.reason = 'Too many failed attempts'))
                           AND f.at < s.at AND f.at > s.at - make_interval(mins => ?)),
                       (SELECT array_agg(DISTINCT f.ip) FROM sign_in_events f WHERE lower(f.username) = lower(s.username) AND f.result = 'FAILURE'
                           AND f.at < s.at AND f.at > s.at - make_interval(mins => ?) AND f.ip IS NOT NULL)
                  FROM sign_in_events s JOIN identities i ON i.id = s.identity_id
                 WHERE s.result = 'SUCCESS' AND s.at > now() - make_interval(mins => ?)
                """).params(r.windowMinutes(), r.windowMinutes(), r.windowMinutes()).query((rs, i) -> {
            long failures = rs.getLong(7);
            if (failures < r.threshold()) return null;
            Map<String, Object> ev = new LinkedHashMap<>();
            ev.put("failuresBefore", failures);
            ev.put("failureIps", strings(rs.getArray(8)));
            ev.put("successIp", rs.getString(4));
            ev.put("successAt", rs.getTimestamp(5).toInstant().toString());
            if (rs.getString(6) != null) ev.put("country", rs.getString(6));
            return new Incidents.Hit(r.key(), "IDENTITY", rs.getString(1), rs.getString(2), rs.getObject(1, UUID.class), null, rs.getString(4),
                    rs.getString(3) + " signed in from " + rs.getString(4) + " after " + failures + " wrong passwords", ev);
        }).list().stream().filter(java.util.Objects::nonNull).toList();
    }

    private List<Incidents.Hit> mfaFailures(Rule r) {
        return db.sql("""
                SELECT s.identity_id, i.display_name, i.username, count(*), array_agg(DISTINCT s.ip) FILTER (WHERE s.ip IS NOT NULL)
                  FROM sign_in_events s JOIN identities i ON i.id = s.identity_id
                 WHERE s.result = 'MFA_FAILED' AND s.at > now() - make_interval(mins => ?)
                 GROUP BY s.identity_id, i.display_name, i.username HAVING count(*) >= ?
                """).params(r.windowMinutes(), r.threshold()).query((rs, i) -> {
            List<String> ips = strings(rs.getArray(5));
            return new Incidents.Hit(r.key(), "IDENTITY", rs.getString(1), rs.getString(2), rs.getObject(1, UUID.class), null,
                    ips.size() == 1 ? ips.getFirst() : null,
                    rs.getLong(4) + " failed MFA codes for " + rs.getString(3) + " after a correct password: their password is probably known",
                    Map.of("mfaFailures", rs.getLong(4), "ips", ips));
        }).list();
    }

    private List<Incidents.Hit> impossibleTravel(Rule r) {
        record Pair(UUID id, String name, String username, String fromCountry, Instant fromAt, String fromIp, String toCountry, Instant toAt, String toIp) {}
        List<Pair> pairs = db.sql("""
                SELECT * FROM (
                    SELECT s.identity_id, i.display_name, i.username,
                           lag(s.country) OVER w AS lag_country, lag(s.at) OVER w AS lag_at, lag(s.ip) OVER w AS lag_ip, s.country, s.at, s.ip
                      FROM sign_in_events s JOIN identities i ON i.id = s.identity_id
                     WHERE s.result = 'SUCCESS' AND s.country IS NOT NULL AND s.at > now() - make_interval(mins => ?) - interval '1 day'
                    WINDOW w AS (PARTITION BY s.identity_id ORDER BY s.at)) x
                 WHERE x.lag_country IS NOT NULL AND x.country <> x.lag_country AND x.at > now() - make_interval(mins => ?)
                """)
                .params(r.windowMinutes(), r.windowMinutes())
                .query((rs, i) -> new Pair(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3), rs.getString(4), rs.getTimestamp(5).toInstant(),
                        rs.getString(6), rs.getString(7), rs.getTimestamp(8).toInstant(), rs.getString(9))).list();
        List<Incidents.Hit> hits = new ArrayList<>();
        for (Pair p : pairs) {
            double km = Geo.distanceKm(p.fromCountry(), p.toCountry());
            if (km < 0) continue;
            double hours = Math.max(1.0 / 60, (p.toAt().getEpochSecond() - p.fromAt().getEpochSecond()) / 3600.0);
            double speed = km / hours;
            if (speed < r.threshold()) continue;
            Map<String, Object> ev = new LinkedHashMap<>();
            ev.put("from", Map.of("country", p.fromCountry(), "ip", String.valueOf(p.fromIp()), "at", p.fromAt().toString()));
            ev.put("to", Map.of("country", p.toCountry(), "ip", String.valueOf(p.toIp()), "at", p.toAt().toString()));
            ev.put("distanceKm", Math.round(km));
            ev.put("minutesApart", Math.round(hours * 60));
            ev.put("speedKmh", Math.round(speed));
            hits.add(new Incidents.Hit(r.key(), "IDENTITY", p.id().toString(), p.name(), p.id(), null, p.toIp(),
                    p.username() + " signed in from " + p.fromCountry() + " then " + p.toCountry() + " " + Math.round(hours * 60)
                            + " minutes later (" + Math.round(km) + " km, " + Math.round(speed) + " km/h)", ev));
        }
        return hits;
    }

    private List<Incidents.Hit> disabledAccount(Rule r) {
        return db.sql("""
                SELECT s.identity_id, i.display_name, i.username, i.status, count(*), array_agg(DISTINCT s.ip) FILTER (WHERE s.ip IS NOT NULL), max(s.at)
                  FROM sign_in_events s JOIN identities i ON i.id = s.identity_id
                 WHERE s.result = 'BLOCKED' AND s.reason LIKE 'Account is %' AND s.at > now() - make_interval(mins => ?)
                 GROUP BY s.identity_id, i.display_name, i.username, i.status HAVING count(*) >= ?
                """).params(r.windowMinutes(), r.threshold()).query((rs, i) -> {
            List<String> ips = strings(rs.getArray(6));
            return new Incidents.Hit(r.key(), "IDENTITY", rs.getString(1), rs.getString(2), rs.getObject(1, UUID.class), null,
                    ips.size() == 1 ? ips.getFirst() : null,
                    plural(rs.getLong(5), "sign-in attempt") + " on " + rs.getString(3) + ", who is " + rs.getString(4).toLowerCase(),
                    Map.of("attempts", rs.getLong(5), "ips", ips, "status", rs.getString(4)));
        }).list();
    }

    private List<Incidents.Hit> dormant(Rule r) {
        return db.sql("""
                SELECT s.identity_id, i.display_name, i.username, s.ip, s.at,
                       (SELECT max(p.at) FROM sign_in_events p WHERE p.identity_id = s.identity_id AND p.result = 'SUCCESS' AND p.at < s.at)
                  FROM sign_in_events s JOIN identities i ON i.id = s.identity_id
                 WHERE s.result = 'SUCCESS' AND s.at > now() - make_interval(mins => ?)
                """).param(r.windowMinutes()).query((rs, i) -> {
            if (rs.getTimestamp(6) == null) return null;
            Instant prev = rs.getTimestamp(6).toInstant();
            long days = (rs.getTimestamp(5).toInstant().getEpochSecond() - prev.getEpochSecond()) / 86400;
            if (days < r.threshold()) return null;
            return new Incidents.Hit(r.key(), "IDENTITY", rs.getString(1), rs.getString(2), rs.getObject(1, UUID.class), null, rs.getString(4),
                    rs.getString(3) + " signed in for the first time in " + days + " days", Map.of("daysSincePrevious", days, "previous", prev.toString()));
        }).list().stream().filter(java.util.Objects::nonNull).toList();
    }

    private List<Incidents.Hit> privilegeOutsideProcess(Rule r) {
        List<Incidents.Hit> hits = new ArrayList<>(db.sql("""
                SELECT g.identity_id, i.display_name, i.username, a.name, e.name, by.display_name, g.granted_at
                  FROM access_grants g JOIN identities i ON i.id = g.identity_id JOIN entitlements e ON e.id = g.entitlement_id
                  JOIN applications a ON a.id = e.app_id JOIN identities by ON by.id = g.granted_by
                 WHERE g.source = 'MANUAL' AND e.risk = 'HIGH' AND g.revoked_at IS NULL AND g.granted_at > now() - make_interval(mins => ?)
                """).param(r.windowMinutes()).query((rs, i) -> new Incidents.Hit(r.key(), "IDENTITY", rs.getString(1), rs.getString(2),
                rs.getObject(1, UUID.class), null, null,
                rs.getString(6) + " gave " + rs.getString(3) + " high-risk access (" + rs.getString(4) + " / " + rs.getString(5) + ") directly, without a request",
                Map.of("app", rs.getString(4), "entitlement", rs.getString(5), "grantedBy", rs.getString(6), "at", rs.getTimestamp(7).toInstant().toString())))
                .list());
        hits.addAll(db.sql("""
                SELECT i.id, i.display_name, i.username, a.actor, a.action, a.details->>'to', a.target_name, a.at
                  FROM audit_events a JOIN identities i ON i.id::text = a.target_id
                 WHERE a.actor_id IS NOT NULL AND a.at > now() - make_interval(mins => ?)
                   AND a.action = 'identity.console_role_changed' AND a.details->>'to' = 'ADMIN'
                UNION ALL
                SELECT i.id, i.display_name, i.username, a.actor, a.action, NULL, a.target_name, a.at
                  FROM audit_events a JOIN identities i ON lower(i.username) = lower(a.details->>'identity')
                 WHERE a.actor_id IS NOT NULL AND a.at > now() - make_interval(mins => ?)
                   AND a.action = 'grant.created' AND (a.details->>'sodOverride')::boolean
                """).params(r.windowMinutes(), r.windowMinutes()).query((rs, i) -> {
            boolean admin = "identity.console_role_changed".equals(rs.getString(5));
            return new Incidents.Hit(r.key(), "IDENTITY", rs.getString(1), rs.getString(2), rs.getObject(1, UUID.class), null, null,
                    admin ? rs.getString(4) + " made " + rs.getString(3) + " a Janus administrator"
                            : rs.getString(4) + " overrode a separation-of-duties block to give " + rs.getString(3) + " " + rs.getString(7),
                    Map.of("by", rs.getString(4), "change", admin ? "Console role: administrator" : "SoD override: " + rs.getString(7),
                            "at", rs.getTimestamp(8).toInstant().toString()));
        }).list());
        return hits;
    }

    private List<Incidents.Hit> scopeProbing(Rule r) {
        return db.sql("""
                SELECT e.workload_id, w.name, w.kind, count(*), (array_agg(DISTINCT e.reason))[1:5], array_agg(DISTINCT e.ip) FILTER (WHERE e.ip IS NOT NULL)
                  FROM workload_events e JOIN workloads w ON w.id = e.workload_id
                 WHERE e.result = 'DENIED' AND e.reason LIKE 'Not granted%' AND e.at > now() - make_interval(mins => ?)
                 GROUP BY e.workload_id, w.name, w.kind HAVING count(*) >= ?
                """).params(r.windowMinutes(), r.threshold()).query((rs, i) -> {
            List<String> ips = strings(rs.getArray(6));
            return new Incidents.Hit(r.key(), "WORKLOAD", rs.getString(1), rs.getString(2), null, rs.getObject(1, UUID.class),
                    ips.size() == 1 ? ips.getFirst() : null,
                    rs.getString(2) + " asked for scopes it doesn't hold " + rs.getLong(4) + " times in " + minutes(r.windowMinutes()),
                    Map.of("refused", rs.getLong(4), "reasons", strings(rs.getArray(5)), "ips", ips, "kind", rs.getString(3)));
        }).list();
    }

    private List<Incidents.Hit> workloadNewIp(Rule r) {
        return db.sql("""
                SELECT e.workload_id, w.name, e.ip, min(e.at)
                  FROM workload_events e JOIN workloads w ON w.id = e.workload_id
                 WHERE e.result = 'ISSUED' AND e.ip IS NOT NULL AND e.at > now() - make_interval(mins => ?)
                   AND EXISTS (SELECT 1 FROM workload_events h WHERE h.workload_id = e.workload_id AND h.result = 'ISSUED' AND h.at < now() - interval '1 day')
                   AND NOT EXISTS (SELECT 1 FROM workload_events h WHERE h.workload_id = e.workload_id AND h.result = 'ISSUED' AND h.ip = e.ip
                                      AND h.at < now() - make_interval(mins => ?) AND h.at > now() - interval '30 days')
                 GROUP BY e.workload_id, w.name, e.ip
                """).params(r.windowMinutes(), r.windowMinutes()).query((rs, i) -> {
            List<String> usual = db.sql("""
                    SELECT ip FROM workload_events WHERE workload_id = ? AND result = 'ISSUED' AND ip IS NOT NULL AND at > now() - interval '30 days'
                     GROUP BY ip ORDER BY count(*) DESC LIMIT 5
                    """).param(rs.getObject(1, UUID.class)).query(String.class).list().stream().filter(x -> {
                try {
                    return !x.equals(rs.getString(3));
                } catch (SQLException e) {
                    return true;
                }
            }).toList();
            return new Incidents.Hit(r.key(), "WORKLOAD", rs.getString(1), rs.getString(2), null, rs.getObject(1, UUID.class), rs.getString(3),
                    rs.getString(2) + " got a token from " + rs.getString(3) + ", an address it hasn't used in 30 days",
                    Map.of("newIp", rs.getString(3), "usualIps", usual, "firstSeen", rs.getTimestamp(4).toInstant().toString()));
        }).list();
    }

    private record VaultEvent(UUID identityId, String name, String actor, String target, String ip, Instant at, String safe) {}

    private List<VaultEvent> reveals(int windowMinutes) {
        return db.sql("""
                SELECT e.identity_id, coalesce(i.display_name, e.actor), e.actor, e.target, e.ip, e.at, e.details->>'safe'
                  FROM external_events e LEFT JOIN identities i ON i.id = e.identity_id
                 WHERE e.source = 'rampart' AND e.type = 'secret.revealed' AND e.at > now() - make_interval(mins => ?)
                 ORDER BY e.at
                """).param(windowMinutes).query((rs, i) -> new VaultEvent(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3),
                rs.getString(4), rs.getString(5), rs.getTimestamp(6).toInstant(), rs.getString(7))).list();
    }

    private List<Incidents.Hit> revealOffHours(Rule r) {
        Map<String, List<VaultEvent>> byActor = new LinkedHashMap<>();
        for (VaultEvent e : reveals(r.windowMinutes())) {
            ZonedDateTime local = e.at().atZone(props.zone());
            boolean weekend = local.getDayOfWeek() == DayOfWeek.SATURDAY || local.getDayOfWeek() == DayOfWeek.SUNDAY;
            int h = local.getHour();
            if (weekend || h < props.workdayStart() || h >= props.workdayEnd()) byActor.computeIfAbsent(e.actor(), k -> new ArrayList<>()).add(e);
        }
        List<Incidents.Hit> hits = new ArrayList<>();
        byActor.forEach((actor, list) -> {
            if (list.size() < r.threshold()) return;
            VaultEvent e = list.getLast();
            String when = e.at().atZone(props.zone()).toLocalTime().withNano(0) + " " + props.timezone() + " on " +
                    e.at().atZone(props.zone()).getDayOfWeek().toString().charAt(0) + e.at().atZone(props.zone()).getDayOfWeek().toString().substring(1).toLowerCase();
            hits.add(subjectForActor(r, e, actor, e.name() + " revealed the password for " + e.target() + " at " + when,
                    Map.of("account", String.valueOf(e.target()), "safe", String.valueOf(e.safe()), "reveals", list.size(),
                            "workingHours", props.workdayStart() + ":00-" + props.workdayEnd() + ":00 " + props.timezone() + ", Monday to Friday")));
        });
        return hits;
    }

    private List<Incidents.Hit> revealWhileRisky(Rule r) {
        List<Incidents.Hit> hits = new ArrayList<>();
        for (VaultEvent e : reveals(r.windowMinutes())) {
            if (e.identityId() == null) continue;
            var open = db.sql("""
                    SELECT number, title, severity FROM incidents WHERE identity_id = ? AND status <> 'RESOLVED' AND opened_at < ?
                       AND severity IN ('MEDIUM', 'HIGH', 'CRITICAL') ORDER BY opened_at LIMIT 1
                    """).params(e.identityId(), java.sql.Timestamp.from(e.at())).query((rs, i) -> new Object[]{rs.getLong(1), rs.getString(2), rs.getString(3)}).optional();
            if (open.isEmpty()) continue;
            Object[] o = open.get();
            hits.add(new Incidents.Hit(r.key(), "IDENTITY", e.identityId().toString(), e.name(), e.identityId(), null, e.ip(),
                    e.name() + " revealed the password for " + e.target() + " while incident #" + o[0] + " about them is open",
                    Map.of("account", String.valueOf(e.target()), "safe", String.valueOf(e.safe()), "openIncident", "#" + o[0] + " " + o[1],
                            "revealedAt", e.at().toString())));
        }
        return hits;
    }

    private List<Incidents.Hit> rotationFailing(Rule r) {
        return db.sql("""
                SELECT e.target, count(*), (array_agg(e.details->>'error' ORDER BY e.at DESC))[1], max(e.details->>'safe')
                  FROM external_events e
                 WHERE e.source = 'rampart' AND e.type = 'account.rotation_failed' AND e.at > now() - make_interval(mins => ?)
                 GROUP BY e.target HAVING count(*) >= ?
                """).params(r.windowMinutes(), r.threshold()).query((rs, i) -> new Incidents.Hit(r.key(), "ACCOUNT", "rampart:" + rs.getString(1),
                rs.getString(1) + " (Rampart)", null, null, null,
                "Rampart couldn't rotate the password for " + rs.getString(1) + " " + rs.getLong(2) + " times",
                Map.of("failures", rs.getLong(2), "lastError", String.valueOf(rs.getString(3)), "safe", String.valueOf(rs.getString(4))))).list();
    }

    private Incidents.Hit subjectForActor(Rule r, VaultEvent e, String actor, String summary, Map<String, Object> ev) {
        if (e.identityId() != null) {
            return new Incidents.Hit(r.key(), "IDENTITY", e.identityId().toString(), e.name(), e.identityId(), null, e.ip(), summary, ev);
        }
        return new Incidents.Hit(r.key(), "ACCOUNT", actor.toLowerCase(), actor, null, null, e.ip(), summary, ev);
    }

    private static Incidents.Hit identityOrAccount(UUID id, String username, String name, String rule, String ip, String summary, Map<String, Object> ev) {
        if (id != null) return new Incidents.Hit(rule, "IDENTITY", id.toString(), name == null ? username : name, id, null, ip, summary, ev);
        return new Incidents.Hit(rule, "ACCOUNT", username, username + " (no such person)", null, null, ip, summary, ev);
    }

    static List<String> strings(Array a) throws SQLException {
        if (a == null) return List.of();
        return Arrays.stream((Object[]) a.getArray()).filter(java.util.Objects::nonNull).map(Object::toString).toList();
    }

    static String minutes(int m) {
        if (m % 1440 == 0) return plural(m / 1440, "day");
        if (m % 60 == 0) return plural(m / 60, "hour");
        return plural(m, "minute");
    }

    static String plural(long n, String word) {
        if (n == 1) return "1 " + word;
        return n + " " + (word.endsWith("ss") ? word + "es" : word + "s");
    }

    static final Set<String> SOURCES = Set.of("SIGN_IN", "GOVERNANCE", "WORKLOAD", "VAULT");
}
