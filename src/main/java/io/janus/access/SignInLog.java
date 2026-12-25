package io.janus.access;

import io.janus.common.Page;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.json.JsonMapper;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/** Every sign-in attempt and its outcome, including the Conditional Access policies evaluated. */
@Component
public class SignInLog {

    public record Event(long id, UUID identityId, String username, String displayName, String clientId, String appName,
                        String ip, String userAgent, String result, String reason, String risk, Object policies, Instant at, String method) {}

    private final JdbcClient db;
    private final JsonMapper json;
    private final io.janus.threat.Geo geo;

    public SignInLog(JdbcClient db, JsonMapper json, io.janus.threat.Geo geo) {
        this.db = db;
        this.json = json;
        this.geo = geo;
    }

    /** Written in its own transaction so failed attempts are recorded even when the caller's work rolls back. */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void record(UUID identityId, String username, UUID appId, String clientId, String method, String ip, String userAgent,
                       String result, String reason, Risk.Level risk, List<ConditionalAccess.PolicyResult> policies) {
        db.sql("""
                INSERT INTO sign_in_events (identity_id, username, app_id, client_id, method, ip, user_agent, result, reason, risk, policies, country)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?)
                """).params(identityId, username == null ? "" : username.toLowerCase(), appId, clientId, method, ip, userAgent, result,
                reason, risk == null ? null : risk.name(), json.writeValueAsString(policies == null ? List.of() : policies), geo.country()).update();
    }

    public Page<Event> search(UUID identityId, String result, String q, Integer page, Integer size) {
        int sz = Page.clampSize(size);
        int pg = page == null ? 0 : Math.max(0, page);
        StringBuilder where = new StringBuilder(" WHERE true");
        List<Object> args = new ArrayList<>();
        if (identityId != null) { where.append(" AND s.identity_id = ?"); args.add(identityId); }
        if (result != null && !result.isBlank()) { where.append(" AND s.result = ?"); args.add(result); }
        if (q != null && !q.isBlank()) {
            where.append(" AND (s.username ILIKE ? OR s.ip ILIKE ? OR a.name ILIKE ?)");
            String like = "%" + q.strip() + "%";
            args.add(like); args.add(like); args.add(like);
        }
        String from = " FROM sign_in_events s LEFT JOIN identities i ON i.id = s.identity_id"
                + " LEFT JOIN applications a ON a.id = coalesce(s.app_id, (SELECT x.id FROM applications x WHERE x.client_id = s.client_id))";
        long total = db.sql("SELECT count(*)" + from + where).params(args).query(Long.class).single();
        List<Object> pageArgs = new ArrayList<>(args);
        pageArgs.add(sz);
        pageArgs.add(pg * sz);
        List<Event> items = db.sql("""
                SELECT s.id, s.identity_id, s.username, i.display_name, s.client_id, a.name, s.ip, s.user_agent, s.result,
                       s.reason, s.risk, s.policies::text, s.at, s.method""" + from + where + " ORDER BY s.at DESC, s.id DESC LIMIT ? OFFSET ?")
                .params(pageArgs).query((rs, i) -> new Event(rs.getLong(1), rs.getObject(2, UUID.class), rs.getString(3), rs.getString(4),
                        rs.getString(5), rs.getString(6), rs.getString(7), rs.getString(8), rs.getString(9), rs.getString(10),
                        rs.getString(11), json.readValue(rs.getString(12), Object.class), rs.getTimestamp(13).toInstant(), rs.getString(14))).list();
        return new Page<>(items, pg, sz, total);
    }
}
