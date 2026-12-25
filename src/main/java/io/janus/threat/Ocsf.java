package io.janus.threat;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import tools.jackson.databind.json.JsonMapper;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Turns Janus's records into events shaped after the Open Cybersecurity Schema Framework (OCSF 1.x): the common
 * format Splunk, Amazon Security Lake, Microsoft Sentinel and most SIEMs can map without custom parsing.
 *
 *  sign-ins and workload tokens -> Authentication (3002)
 *  identity and lifecycle changes -> Account Change (3001); grants -> User Access Management (3005);
 *  group changes -> Group Management (3006); everything else in the audit trail -> API Activity (6003)
 *  alerts -> Detection Finding (2004); incident updates -> Incident Finding (2005)
 *  Rampart and other connected systems -> API Activity (6003), with their own product name
 *
 * Janus-specific fields that have no OCSF attribute go in "unmapped".
 */
@Component
public class Ocsf {

    public static final String VERSION = "1.3.0";

    /** One event ready to send: its Splunk sourcetype, time, and OCSF body. */
    public record Event(String source, String sourceId, String sourcetype, long timeMillis, Map<String, Object> body) {}

    private final JdbcClient db;
    private final JsonMapper json;

    public Ocsf(JdbcClient db, JsonMapper json) {
        this.db = db;
        this.json = json;
    }

    /** Loads and converts the given outbox references, keeping their order. Unknown or vanished rows are skipped. */
    public List<Event> load(List<String[]> refs) {
        Map<String, List<String>> bySource = new LinkedHashMap<>();
        for (String[] r : refs) bySource.computeIfAbsent(r[0], k -> new ArrayList<>()).add(r[1]);
        Map<String, Event> found = new LinkedHashMap<>();
        bySource.forEach((source, ids) -> {
            for (Event e : load(source, ids)) found.put(source + ":" + e.sourceId(), e);
        });
        List<Event> out = new ArrayList<>();
        for (String[] r : refs) {
            Event e = found.get(r[0] + ":" + r[1]);
            if (e != null) out.add(e);
        }
        return out;
    }

    List<Event> load(String source, List<String> ids) {
        return switch (source) {
            case "sign_in" -> db.sql("""
                    SELECT s.id, s.at, s.identity_id, s.username, s.client_id, a.name, s.method, s.ip, s.user_agent, s.result, s.reason, s.risk,
                           s.policies::text, s.country
                      FROM sign_in_events s LEFT JOIN applications a ON a.id = s.app_id WHERE s.id = ANY(?::bigint[])
                    """).param(ids.toArray(new String[0])).query(this::signIn).list();
            case "audit" -> db.sql("SELECT id, at, actor_id, actor, action, target_type, target_id, target_name, details::text FROM audit_events WHERE id = ANY(?::bigint[])")
                    .param(ids.toArray(new String[0])).query(this::audit).list();
            case "workload" -> db.sql("""
                    SELECT e.id, e.at, e.workload_id, w.name, w.kind, e.client_id, e.grant_type, e.on_behalf_of, i.username, e.scopes, e.result, e.reason, e.ip
                      FROM workload_events e LEFT JOIN workloads w ON w.id = e.workload_id LEFT JOIN identities i ON i.id = e.on_behalf_of
                     WHERE e.id = ANY(?::bigint[])
                    """).param(ids.toArray(new String[0])).query(this::workload).list();
            case "external" -> db.sql("SELECT id, at, source, external_id, type, actor, ip, target, details::text FROM external_events WHERE id = ANY(?::bigint[])")
                    .param(ids.toArray(new String[0])).query(this::external).list();
            case "alert" -> db.sql("""
                    SELECT l.id, l.at, l.rule_key, r.name, r.description, l.severity, l.subject_type, l.subject_key, l.subject_name, l.ip, l.summary,
                           l.evidence::text, r.mitre_technique, r.mitre_name, r.mitre_tactic, x.number, x.id
                      FROM alerts l JOIN detection_rules r ON r.key = l.rule_key JOIN incidents x ON x.id = l.incident_id
                     WHERE l.id = ANY(?::uuid[])
                    """).param(ids.toArray(new String[0])).query(this::alert).list();
            case "incident" -> db.sql("""
                    SELECT e.id, e.at, e.kind, e.actor, e.text, x.id, x.number, x.title, x.severity, x.status, x.resolution, x.subject_type,
                           x.subject_name, a.username, (SELECT min(f.id) FROM incident_events f WHERE f.incident_id = x.id) = e.id
                      FROM incident_events e JOIN incidents x ON x.id = e.incident_id LEFT JOIN identities a ON a.id = x.assignee_id
                     WHERE e.id = ANY(?::bigint[])
                    """).param(ids.toArray(new String[0])).query(this::incident).list();
            default -> List.of();
        };
    }

    // ------------------------------------------------------------------ mappings
    private Event signIn(ResultSet rs, int i) throws SQLException {
        String result = rs.getString(10);
        boolean ok = "SUCCESS".equals(result);
        Map<String, Object> e = base(3002, "Authentication", 3, "Identity & Access Management", 1, "Logon", rs.getTimestamp(2), "Janus",
                "sign_in:" + rs.getLong(1));
        e.put("severity_id", ok ? 1 : "BLOCKED".equals(result) ? 3 : 2);
        e.put("severity", ok ? "Informational" : "BLOCKED".equals(result) ? "Medium" : "Low");
        e.put("status_id", ok ? 1 : 2);
        e.put("status", ok ? "Success" : "Failure");
        if (rs.getString(11) != null) e.put("status_detail", rs.getString(11));
        e.put("user", user(rs.getString(4), rs.getString(3), 1));
        Map<String, Object> src = new LinkedHashMap<>();
        if (rs.getString(8) != null) src.put("ip", rs.getString(8));
        if (rs.getString(14) != null) src.put("location", Map.of("country", rs.getString(14)));
        if (!src.isEmpty()) e.put("src_endpoint", src);
        if (rs.getString(9) != null) e.put("http_request", Map.of("user_agent", rs.getString(9)));
        e.put("service", Map.of("name", rs.getString(6) == null ? "Janus console" : rs.getString(6)));
        String method = rs.getString(7);
        if (method != null) e.put("is_mfa", method.contains("TOTP") || method.contains("PASSKEY") || method.contains("MFA") || method.contains("WEBAUTHN"));
        Map<String, Object> unmapped = new LinkedHashMap<>();
        unmapped.put("result", result);
        if (method != null) unmapped.put("method", method);
        if (rs.getString(5) != null) unmapped.put("client_id", rs.getString(5));
        if (rs.getString(12) != null) unmapped.put("risk", rs.getString(12));
        unmapped.put("conditional_access", json.readValue(rs.getString(13), Object.class));
        e.put("unmapped", unmapped);
        return new Event("sign_in", String.valueOf(rs.getLong(1)), "janus:authentication", rs.getTimestamp(2).getTime(), e);
    }

    private Event audit(ResultSet rs, int i) throws SQLException {
        String action = rs.getString(5);
        String targetType = rs.getString(6);
        Map<String, Object> details = json.readValue(rs.getString(9), Map.class);
        int cls;
        String clsName;
        int activity = 99;
        String activityName = action;
        if (action.startsWith("grant.")) {
            cls = 3005;
            clsName = "User Access Management";
            if (action.equals("grant.created")) { activity = 1; activityName = "Assign Privileges"; }
            if (action.equals("grant.revoked")) { activity = 2; activityName = "Revoke Privileges"; }
        } else if (action.startsWith("group.")) {
            cls = 3006;
            clsName = "Group Management";
        } else if (action.startsWith("identity.") || action.startsWith("lifecycle.")) {
            cls = 3001;
            clsName = "Account Change";
            if (action.equals("identity.created") || action.equals("lifecycle.joiner")) { activity = 1; activityName = "Create"; }
            if (action.equals("identity.status_changed")) {
                boolean enable = "ACTIVE".equals(details.get("to"));
                activity = enable ? 2 : 5;
                activityName = enable ? "Enable" : "Disable";
            }
            if (action.equals("identity.password_changed") || action.equals("identity.password_set")) { activity = 3; activityName = "Password Change"; }
        } else {
            cls = 6003;
            clsName = "API Activity";
        }
        Map<String, Object> e = base(cls, clsName, cls >= 6000 ? 6 : 3, cls >= 6000 ? "Application Activity" : "Identity & Access Management",
                activity, activityName, rs.getTimestamp(2), "Janus", "audit:" + rs.getLong(1));
        e.put("severity_id", 1);
        e.put("severity", "Informational");
        e.put("actor", Map.of("user", user(rs.getString(4), rs.getString(3), rs.getString(3) == null ? 3 : 1)));
        if (cls == 6003) e.put("api", Map.of("operation", action));
        Map<String, Object> target = new LinkedHashMap<>();
        if (targetType != null) target.put("type", targetType);
        if (rs.getString(7) != null) target.put("uid", rs.getString(7));
        if (rs.getString(8) != null) target.put("name", rs.getString(8));
        if ("identity".equals(targetType)) e.put("user", user(rs.getString(8), rs.getString(7), 1));
        else if (!target.isEmpty()) e.put("resources", List.of(target));
        e.put("unmapped", Map.of("action", action, "details", details));
        return new Event("audit", String.valueOf(rs.getLong(1)), "janus:audit", rs.getTimestamp(2).getTime(), e);
    }

    private Event workload(ResultSet rs, int i) throws SQLException {
        boolean ok = "ISSUED".equals(rs.getString(11));
        Map<String, Object> e = base(3002, "Authentication", 3, "Identity & Access Management", 1, "Logon", rs.getTimestamp(2), "Janus",
                "workload:" + rs.getLong(1));
        e.put("severity_id", ok ? 1 : 2);
        e.put("severity", ok ? "Informational" : "Low");
        e.put("status_id", ok ? 1 : 2);
        e.put("status", ok ? "Success" : "Failure");
        if (rs.getString(12) != null) e.put("status_detail", rs.getString(12));
        Map<String, Object> u = user(rs.getString(4) == null ? rs.getString(6) : rs.getString(4), rs.getString(6), 99);
        u.put("type", rs.getString(5) == null ? "Workload" : rs.getString(5));
        e.put("user", u);
        if (rs.getString(13) != null) e.put("src_endpoint", Map.of("ip", rs.getString(13)));
        e.put("auth_protocol_id", 99);
        e.put("auth_protocol", "OAuth 2.0 " + ("TOKEN_EXCHANGE".equals(rs.getString(7)) ? "token exchange (RFC 8693)" : "client credentials"));
        Map<String, Object> unmapped = new LinkedHashMap<>();
        unmapped.put("workload_id", String.valueOf(rs.getObject(3)));
        unmapped.put("grant_type", rs.getString(7));
        unmapped.put("scopes", rs.getArray(10) == null ? List.of() : List.of((String[]) rs.getArray(10).getArray()));
        if (rs.getString(9) != null) unmapped.put("on_behalf_of", rs.getString(9));
        e.put("unmapped", unmapped);
        return new Event("workload", String.valueOf(rs.getLong(1)), "janus:workload", rs.getTimestamp(2).getTime(), e);
    }

    private Event external(ResultSet rs, int i) throws SQLException {
        String source = rs.getString(3);
        String product = source.substring(0, 1).toUpperCase() + source.substring(1);
        Map<String, Object> e = base(6003, "API Activity", 6, "Application Activity", 99, rs.getString(5), rs.getTimestamp(2), product,
                source + ":" + rs.getString(4));
        e.put("severity_id", 1);
        e.put("severity", "Informational");
        e.put("api", Map.of("operation", rs.getString(5)));
        if (rs.getString(6) != null) e.put("actor", Map.of("user", user(rs.getString(6), null, 1)));
        if (rs.getString(7) != null) e.put("src_endpoint", Map.of("ip", rs.getString(7)));
        if (rs.getString(8) != null) e.put("resources", List.of(Map.of("name", rs.getString(8))));
        e.put("unmapped", Map.of("details", json.readValue(rs.getString(9), Object.class)));
        return new Event("external", String.valueOf(rs.getLong(1)), source + ":audit", rs.getTimestamp(2).getTime(), e);
    }

    private Event alert(ResultSet rs, int i) throws SQLException {
        Map<String, Object> e = base(2004, "Detection Finding", 2, "Findings", 1, "Create", rs.getTimestamp(2), "Janus", "alert:" + rs.getString(1));
        severity(e, rs.getString(6));
        e.put("status_id", 1);
        e.put("status", "New");
        Map<String, Object> info = new LinkedHashMap<>();
        info.put("uid", rs.getString(1));
        info.put("title", rs.getString(11));
        info.put("desc", rs.getString(5));
        info.put("types", List.of(rs.getString(4)));
        info.put("analytic", Map.of("uid", rs.getString(3), "name", rs.getString(4), "type_id", 1, "type", "Rule"));
        if (rs.getString(13) != null) {
            info.put("attacks", List.of(Map.of("technique", Map.of("uid", rs.getString(13), "name", rs.getString(14)),
                    "tactic", Map.of("name", rs.getString(15)), "version", "v16")));
        }
        e.put("finding_info", info);
        List<Map<String, Object>> observables = new ArrayList<>();
        if (rs.getString(10) != null) observables.add(Map.of("name", "src_endpoint.ip", "type_id", 2, "type", "IP Address", "value", rs.getString(10)));
        if ("IDENTITY".equals(rs.getString(7)) || "ACCOUNT".equals(rs.getString(7))) {
            observables.add(Map.of("name", "user.name", "type_id", 4, "type", "User Name", "value", rs.getString(9)));
        }
        if (!observables.isEmpty()) e.put("observables", observables);
        Map<String, Object> unmapped = new LinkedHashMap<>();
        unmapped.put("subject_type", rs.getString(7));
        unmapped.put("subject", rs.getString(9));
        unmapped.put("incident", rs.getLong(16));
        unmapped.put("incident_id", rs.getString(17));
        unmapped.put("evidence", json.readValue(rs.getString(12), Object.class));
        e.put("unmapped", unmapped);
        return new Event("alert", rs.getString(1), "janus:finding", rs.getTimestamp(2).getTime(), e);
    }

    private Event incident(ResultSet rs, int i) throws SQLException {
        String status = rs.getString(10);
        String kind = rs.getString(3);
        int activity = "RESOLVED".equals(status) && "STATUS".equals(kind) ? 3 : rs.getBoolean(15) ? 1 : 2;
        Map<String, Object> e = base(2005, "Incident Finding", 2, "Findings", activity, activity == 3 ? "Close" : activity == 1 ? "Create" : "Update", rs.getTimestamp(2),
                "Janus", "incident_event:" + rs.getLong(1));
        severity(e, rs.getString(9));
        int statusId = switch (status) { case "NEW" -> 1; case "INVESTIGATING", "CONTAINED" -> 2; default -> 4; };
        e.put("status_id", statusId);
        e.put("status", status.charAt(0) + status.substring(1).toLowerCase());
        e.put("finding_info_list", List.of(Map.of("uid", rs.getString(6), "title", rs.getString(8))));
        e.put("desc", rs.getString(5));
        if (rs.getString(14) != null) e.put("assignee", Map.of("name", rs.getString(14)));
        if (rs.getString(11) != null) {
            int verdict = switch (rs.getString(11)) { case "FALSE_POSITIVE" -> 1; case "TRUE_POSITIVE" -> 2; default -> 4; };
            e.put("verdict_id", verdict);
            e.put("verdict", switch (verdict) { case 1 -> "False Positive"; case 2 -> "True Positive"; default -> "Benign"; });
        }
        e.put("unmapped", Map.of("incident", rs.getLong(7), "update", kind, "by", rs.getString(4), "subject_type", rs.getString(12),
                "subject", rs.getString(13)));
        return new Event("incident", String.valueOf(rs.getLong(1)), "janus:incident", rs.getTimestamp(2).getTime(), e);
    }

    // ------------------------------------------------------------------ helpers
    static Map<String, Object> base(int classUid, String className, int categoryUid, String categoryName, int activityId, String activityName,
                                    Timestamp at, String product, String uid) {
        Map<String, Object> e = new LinkedHashMap<>();
        e.put("class_uid", classUid);
        e.put("class_name", className);
        e.put("category_uid", categoryUid);
        e.put("category_name", categoryName);
        e.put("activity_id", activityId);
        e.put("activity_name", activityName);
        e.put("type_uid", classUid * 100L + activityId);
        e.put("time", at.getTime());
        e.put("metadata", Map.of("version", VERSION, "uid", uid, "product", Map.of("name", product, "vendor_name", product)));
        return e;
    }

    static void severity(Map<String, Object> e, String sev) {
        int id = switch (sev) { case "LOW" -> 2; case "MEDIUM" -> 3; case "HIGH" -> 4; case "CRITICAL" -> 5; default -> 0; };
        e.put("severity_id", id);
        e.put("severity", sev.charAt(0) + sev.substring(1).toLowerCase());
    }

    static Map<String, Object> user(String name, Object uid, int typeId) {
        Map<String, Object> u = new LinkedHashMap<>();
        if (name != null) u.put("name", name);
        if (uid != null) u.put("uid", uid.toString());
        u.put("type_id", typeId);
        u.put("type", switch (typeId) { case 1 -> "User"; case 3 -> "System"; default -> "Other"; });
        return u;
    }
}
