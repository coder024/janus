package io.janus.threat;

import io.janus.common.ApiException;
import io.janus.common.JanusProperties;
import io.janus.workload.Workloads;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.json.JsonMapper;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Receives security events from connected systems, such as Rampart's privileged-access audit trail, so detection
 * rules can correlate them with sign-ins ("a person under investigation just revealed a root password") and the
 * SIEM export carries them too.
 *
 * Callers are workloads: they get a short-lived token from Janus with the client-credentials grant and the
 * janus-soc:events.write scope. The token must be one Janus issued and hasn't revoked (the workload kill switch
 * works here immediately), and events are idempotent on (source, id), so retries never duplicate them.
 */
@Service
public class EventIngest {

    public static final String SCOPE = "janus-soc:events.write";
    static final int MAX_EVENTS = 500;
    private static final Pattern SOURCE = Pattern.compile("[a-z][a-z0-9-]{1,39}");

    public record InEvent(String id, Instant at, String type, String actor, String ip, String target, Map<String, Object> details) {}

    public record Batch(String source, List<InEvent> events) {}

    public record Result(int accepted, int duplicates, String workload) {}

    private final JdbcClient db;
    private final JsonMapper json;
    private final JwtDecoder jwts;
    private final OAuth2AuthorizationService authorizations;
    private final Workloads workloads;
    private final JanusProperties props;

    public EventIngest(JdbcClient db, JsonMapper json, JwtDecoder jwts, OAuth2AuthorizationService authorizations, Workloads workloads,
                       JanusProperties props) {
        this.db = db;
        this.json = json;
        this.jwts = jwts;
        this.authorizations = authorizations;
        this.workloads = workloads;
        this.props = props;
    }

    /** Checks the bearer token; returns the calling workload's name. */
    public String authenticate(String authorization) {
        if (authorization == null || !authorization.regionMatches(true, 0, "Bearer ", 0, 7)) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "TOKEN_REQUIRED", "Send a bearer token from Janus with the " + SCOPE + " scope");
        }
        String token = authorization.substring(7).strip();
        Jwt jwt;
        try {
            jwt = jwts.decode(token);
        } catch (JwtException e) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_TOKEN", "The token isn't valid or has expired");
        }
        if (!props.issuer().replaceAll("/+$", "").equals(String.valueOf(jwt.getClaimAsString("iss")).replaceAll("/+$", ""))) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_TOKEN", "The token wasn't issued by this Janus");
        }
        // Self-contained tokens stay valid until they expire unless we check: the kill switch deletes the stored authorization.
        if (db.sql("SELECT count(*) FROM oauth2_authorization WHERE access_token_value = ?").param(token).query(Long.class).single() == 0) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "TOKEN_REVOKED", "The token has been revoked");
        }
        List<String> scopes = jwt.getClaimAsStringList("scope");
        if (scopes == null) {
            String s = jwt.getClaimAsString("scope");
            scopes = s == null ? List.of() : List.of(s.split(" "));
        }
        if (!scopes.contains(SCOPE)) throw new ApiException(HttpStatus.FORBIDDEN, "INSUFFICIENT_SCOPE", "The token needs the " + SCOPE + " scope");
        return workloads.byClientId(jwt.getClaimAsString("client_id") == null ? jwt.getSubject() : jwt.getClaimAsString("client_id"))
                .filter(w -> "ACTIVE".equals(w.status()))
                .map(Workloads.Workload::name)
                .orElseThrow(() -> new ApiException(HttpStatus.FORBIDDEN, "NOT_A_WORKLOAD", "Only active registered workloads can send events"));
    }

    @Transactional
    public Result ingest(String workload, Batch batch) {
        if (batch == null || batch.source() == null || !SOURCE.matcher(batch.source()).matches()) {
            throw ApiException.badRequest("INVALID_SOURCE", "source is a short lowercase name, like \"rampart\"");
        }
        if (batch.events() == null || batch.events().isEmpty()) return new Result(0, 0, workload);
        if (batch.events().size() > MAX_EVENTS) throw ApiException.badRequest("TOO_MANY", "Send at most " + MAX_EVENTS + " events at a time");
        int accepted = 0;
        for (InEvent e : batch.events()) {
            if (e.id() == null || e.id().isBlank() || e.id().length() > 100) throw ApiException.badRequest("INVALID_EVENT", "Every event needs an id");
            if (e.type() == null || e.type().isBlank()) throw ApiException.badRequest("INVALID_EVENT", "Every event needs a type");
            Instant at = e.at() == null ? Instant.now() : e.at();
            accepted += db.sql("""
                    INSERT INTO external_events (source, external_id, type, actor, identity_id, ip, target, details, at)
                    VALUES (?, ?, ?, ?, (SELECT id FROM identities WHERE lower(username) = lower(?)), ?, ?, ?::jsonb, ?)
                    ON CONFLICT (source, external_id) DO NOTHING
                    """).params(batch.source(), e.id(), cut(e.type(), 60), cut(e.actor(), 254), e.actor(), cut(e.ip(), 64), cut(e.target(), 300),
                    json.writeValueAsString(e.details() == null ? Map.of() : e.details()), Timestamp.from(at)).update();
        }
        return new Result(accepted, batch.events().size() - accepted, workload);
    }

    public record Source(String source, long events, Instant lastEventAt, Instant lastReceivedAt) {}

    public List<Source> sources() {
        return db.sql("SELECT source, count(*), max(at), max(received_at) FROM external_events GROUP BY source ORDER BY source")
                .query((rs, i) -> new Source(rs.getString(1), rs.getLong(2), rs.getTimestamp(3).toInstant(), rs.getTimestamp(4).toInstant())).list();
    }

    static String cut(String s, int n) {
        return s == null || s.length() <= n ? s : s.substring(0, n);
    }
}
