package io.janus.common;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import tools.jackson.databind.json.JsonMapper;

import java.util.Map;
import java.util.UUID;

/** Writes the append-only audit trail. Called inside the same transaction as the change it records. */
@Component
public class Audit {

    /** Who did something: a person, or a system process. */
    public record Actor(UUID id, String name) {
        public static final Actor SYSTEM = new Actor(null, "system");
        public static Actor of(String name) { return new Actor(null, name); }
    }

    private final JdbcClient db;
    private final JsonMapper json;

    public Audit(JdbcClient db, JsonMapper json) {
        this.db = db;
        this.json = json;
    }

    public void record(Actor actor, String action, String targetType, Object targetId, String targetName, Map<String, ?> details) {
        db.sql("""
                INSERT INTO audit_events (actor_id, actor, action, target_type, target_id, target_name, details)
                VALUES (?, ?, ?, ?, ?, ?, ?::jsonb)
                """)
                .params(actor.id(), actor.name(), action, targetType, targetId == null ? null : targetId.toString(), targetName,
                        json.writeValueAsString(details == null ? Map.of() : details))
                .update();
    }

    public void record(Actor actor, String action, String targetType, Object targetId, String targetName) {
        record(actor, action, targetType, targetId, targetName, Map.of());
    }
}
