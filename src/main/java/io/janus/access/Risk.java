package io.janus.access;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * Sign-in risk from Janus's own sign-in history. Deterministic and explainable:
 *  HIGH   - 5+ failed sign-ins for this username in 15 minutes (guessing), or 20+ failures from this IP across
 *           3+ usernames in 15 minutes (password spraying)
 *  MEDIUM - an IP this person has never signed in from successfully, when they have history
 *  LOW    - otherwise
 *
 * An open security incident about the person raises it: HIGH or CRITICAL incidents make every sign-in HIGH risk,
 * MEDIUM ones at least MEDIUM, until an analyst resolves the incident. Conditional Access reads this at every
 * sign-in, so a person under investigation is stepped up or blocked straight away (continuous evaluation).
 */
@Component
public class Risk {

    public enum Level { LOW, MEDIUM, HIGH }

    public record Assessment(Level level, List<String> reasons) {}

    private final JdbcClient db;

    public Risk(JdbcClient db) {
        this.db = db;
    }

    public Assessment assess(UUID identityId, String username, String ip) {
        List<String> reasons = new ArrayList<>();
        long userFailures = db.sql("""
                SELECT count(*) FROM sign_in_events
                 WHERE lower(username) = lower(?) AND result IN ('FAILURE', 'MFA_FAILED') AND at > now() - interval '15 minutes'
                """).param(username).query(Long.class).single();
        if (userFailures >= 5) reasons.add(userFailures + " failed sign-ins for this account in 15 minutes");
        if (ip != null) {
            var spray = db.sql("""
                    SELECT count(*) AS failures, count(DISTINCT lower(username)) AS accounts FROM sign_in_events
                     WHERE ip = ? AND result = 'FAILURE' AND at > now() - interval '15 minutes'
                    """).param(ip).query((rs, i) -> new long[]{rs.getLong(1), rs.getLong(2)}).single();
            if (spray[0] >= 20 && spray[1] >= 3) reasons.add("Password spraying from this IP: " + spray[0] + " failures across " + spray[1] + " accounts");
        }
        boolean attack = !reasons.isEmpty();
        String incidentLevel = null;
        if (identityId != null) {
            var open = db.sql("""
                    SELECT severity, number, title FROM incidents WHERE identity_id = ? AND status <> 'RESOLVED' AND severity <> 'LOW'
                     ORDER BY array_position(ARRAY['LOW','MEDIUM','HIGH','CRITICAL'], severity) DESC LIMIT 1
                    """).param(identityId).query((rs, i) -> new String[]{rs.getString(1), rs.getString(2), rs.getString(3)}).optional();
            if (open.isPresent()) {
                incidentLevel = "MEDIUM".equals(open.get()[0]) ? "MEDIUM" : "HIGH";
                reasons.add("Open security incident #" + open.get()[1] + ": " + open.get()[2]);
            }
        }
        if (attack || "HIGH".equals(incidentLevel)) return new Assessment(Level.HIGH, reasons);
        if ("MEDIUM".equals(incidentLevel)) return new Assessment(Level.MEDIUM, reasons);
        if (identityId != null && ip != null) {
            var seen = db.sql("""
                    SELECT count(*) FILTER (WHERE ip = ?) AS here, count(*) AS total FROM sign_in_events
                     WHERE identity_id = ? AND result = 'SUCCESS' AND at > now() - interval '90 days'
                    """).params(ip, identityId).query((rs, i) -> new long[]{rs.getLong(1), rs.getLong(2)}).single();
            if (seen[1] > 0 && seen[0] == 0) return new Assessment(Level.MEDIUM, List.of("First sign-in from this IP address"));
        }
        return new Assessment(Level.LOW, List.of());
    }
}
