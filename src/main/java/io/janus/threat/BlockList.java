package io.janus.threat;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

import java.util.Optional;

/** IP addresses refused at sign-in and at the token endpoint, usually because an incident response blocked them. */
@Component
public class BlockList {

    public record Block(String ip, String reason, Long incidentNumber) {}

    private final JdbcClient db;

    public BlockList(JdbcClient db) {
        this.db = db;
    }

    public Optional<Block> find(String ip) {
        if (ip == null || ip.isBlank()) return Optional.empty();
        return db.sql("""
                SELECT b.ip, b.reason, i.number FROM blocked_ips b LEFT JOIN incidents i ON i.id = b.incident_id
                 WHERE b.ip = ? AND (b.expires_at IS NULL OR b.expires_at > now())
                """).param(ip).query((rs, n) -> new Block(rs.getString(1), rs.getString(2), (Long) rs.getObject(3))).optional();
    }

    /** Shown to administrators and in the sign-in log. */
    public static String describe(Block b) {
        return "Blocked IP address" + (b.incidentNumber() == null ? "" : " (incident #" + b.incidentNumber() + ")");
    }
}
