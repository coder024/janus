package io.janus.threat;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.janus.common.ApiException;
import io.janus.common.Audit;
import io.janus.common.Audit.Actor;
import io.janus.common.JanusProperties;
import io.janus.oidc.SigningKeys;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Shared Signals Framework transmitter. When Janus ends someone's sessions, disables or re-enables their account,
 * or changes their risk level, every connected receiver (Rampart, for one) hears about it within seconds as a
 * signed Security Event Token (RFC 8417) pushed to its endpoint (RFC 8935), using the CAEP and RISC event types.
 *
 * Events are queued in the same transaction as the change, and delivered with retries by {@link #deliver()}.
 * Each token is signed with Janus's current OIDC signing key, so receivers verify it with the same JWKS they
 * already use for ID tokens.
 */
@Service
public class Signals {

    public static final String SESSION_REVOKED = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
    public static final String RISK_LEVEL_CHANGE = "https://schemas.openid.net/secevent/caep/event-type/risk-level-change";
    public static final String ACCOUNT_DISABLED = "https://schemas.openid.net/secevent/risc/event-type/account-disabled";
    public static final String ACCOUNT_ENABLED = "https://schemas.openid.net/secevent/risc/event-type/account-enabled";

    static final int MAX_ATTEMPTS = 30;
    private static final Logger log = LoggerFactory.getLogger(Signals.class);

    public record Receiver(UUID id, String name, UUID appId, String appName, String endpoint, String audience, boolean enabled,
                           Instant createdAt, Instant lastSuccessAt, String lastError, Instant lastErrorAt, long delivered, long pending) {}

    public record Sent(long id, String receiver, String jti, String eventType, String subject, String reason, Integer status, Instant at) {}

    private final JdbcClient db;
    private final JsonMapper json;
    private final SigningKeys keys;
    private final JanusProperties props;
    private final SecurityProperties security;
    private final Audit audit;
    private final TransactionTemplate tx;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    public Signals(JdbcClient db, JsonMapper json, SigningKeys keys, JanusProperties props, SecurityProperties security, Audit audit,
                   TransactionTemplate tx) {
        this.db = db;
        this.json = json;
        this.keys = keys;
        this.props = props;
        this.security = security;
        this.audit = audit;
        this.tx = tx;
    }

    // ------------------------------------------------------------------ what happened
    public void sessionRevoked(String email, String reason) {
        enqueue(SESSION_REVOKED, email, Map.of("initiating_entity", "admin"), reason);
    }

    public void accountDisabled(String email, String reason) {
        enqueue(ACCOUNT_DISABLED, email, Map.of(), reason);
    }

    public void accountEnabled(String email) {
        enqueue(ACCOUNT_ENABLED, email, Map.of(), "Account active again");
    }

    public void riskChanged(String email, String current, String previous, String reason) {
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("principal", "USER");
        p.put("current_level", current);
        if (previous != null) p.put("previous_level", previous);
        if (reason != null) p.put("risk_reason", reason);
        enqueue(RISK_LEVEL_CHANGE, email, p, reason);
    }

    /** Queues the event for every enabled receiver, in the caller's transaction. */
    void enqueue(String type, String email, Map<String, Object> payload, String reason) {
        if (email == null || email.isBlank()) return;
        db.sql("""
                INSERT INTO signal_outbox (receiver_id, event_type, subject_email, payload, reason)
                SELECT id, ?, ?, ?::jsonb, ? FROM signal_receivers WHERE enabled
                """).params(type, email.toLowerCase(), json.writeValueAsString(payload), truncate(reason, 300)).update();
    }

    // ------------------------------------------------------------------ receivers
    public List<Receiver> receivers() {
        return db.sql("""
                SELECT r.id, r.name, r.app_id, a.name, r.endpoint, r.audience, r.enabled, r.created_at, r.last_success_at, r.last_error,
                       r.last_error_at, r.delivered, (SELECT count(*) FROM signal_outbox o WHERE o.receiver_id = r.id)
                  FROM signal_receivers r LEFT JOIN applications a ON a.id = r.app_id ORDER BY r.name
                """).query((rs, i) -> new Receiver(rs.getObject(1, UUID.class), rs.getString(2), rs.getObject(3, UUID.class), rs.getString(4),
                rs.getString(5), rs.getString(6), rs.getBoolean(7), rs.getTimestamp(8).toInstant(), ts(rs.getTimestamp(9)), rs.getString(10),
                ts(rs.getTimestamp(11)), rs.getLong(12), rs.getLong(13))).list();
    }

    public Receiver receiver(UUID id) {
        return receivers().stream().filter(r -> r.id().equals(id)).findFirst().orElseThrow(() -> ApiException.notFound("Receiver"));
    }

    @Transactional
    public Receiver saveReceiver(UUID id, String name, UUID appId, String endpoint, String audience, boolean enabled, Actor actor) {
        if (name == null || name.isBlank()) throw ApiException.badRequest("NAME_REQUIRED", "A receiver needs a name");
        Endpoints.check(endpoint, security.allowHttp());
        if (audience == null || audience.isBlank()) audience = endpoint;
        UUID rid = id == null ? UUID.randomUUID() : id;
        if (id == null) {
            db.sql("INSERT INTO signal_receivers (id, name, app_id, endpoint, audience, enabled) VALUES (?, ?, ?, ?, ?, ?)")
                    .params(rid, name.strip(), appId, endpoint.strip(), audience.strip(), enabled).update();
        } else if (db.sql("UPDATE signal_receivers SET name = ?, app_id = ?, endpoint = ?, audience = ?, enabled = ? WHERE id = ?")
                .params(name.strip(), appId, endpoint.strip(), audience.strip(), enabled, rid).update() == 0) {
            throw ApiException.notFound("Receiver");
        }
        audit.record(actor, id == null ? "signals.receiver_created" : "signals.receiver_updated", "signal_receiver", rid, name,
                Map.of("endpoint", endpoint, "enabled", enabled));
        return receiver(rid);
    }

    @Transactional
    public void deleteReceiver(UUID id, Actor actor) {
        Receiver r = receiver(id);
        db.sql("DELETE FROM signal_receivers WHERE id = ?").param(id).update();
        audit.record(actor, "signals.receiver_deleted", "signal_receiver", id, r.name());
    }

    /** Sends a session-revoked for a made-up subject straight away, to check the receiver end to end. */
    public int test(UUID id, Actor actor) {
        Receiver r = receiver(id);
        String jti = UUID.randomUUID().toString();
        int status = post(r.endpoint(), sign(r.audience(), jti, SESSION_REVOKED, "signals-test@janus.invalid",
                Map.of("initiating_entity", "admin"), "Test from the Janus console"));
        audit.record(actor, "signals.receiver_tested", "signal_receiver", id, r.name(), Map.of("status", status));
        return status;
    }

    public List<Sent> recent(int limit) {
        return db.sql("""
                SELECT l.id, r.name, l.jti, l.event_type, l.subject_email, l.reason, l.status, l.at
                  FROM signal_log l JOIN signal_receivers r ON r.id = l.receiver_id ORDER BY l.id DESC LIMIT ?
                """).param(Math.min(Math.max(limit, 1), 200)).query((rs, i) -> new Sent(rs.getLong(1), rs.getString(2), rs.getString(3),
                rs.getString(4), rs.getString(5), rs.getString(6), (Integer) rs.getObject(7), rs.getTimestamp(8).toInstant())).list();
    }

    // ------------------------------------------------------------------ delivery
    record Due(long id, UUID receiverId, String endpoint, String audience, String type, String email, String payload, String reason, int attempts) {}

    /** Pushes due events, oldest first. Returns how many were accepted. */
    public int deliver() {
        int sent = 0;
        for (int batch = 0; batch < 10; batch++) {
            Integer n = tx.execute(s -> {
                List<Due> due = db.sql("""
                        SELECT o.id, o.receiver_id, r.endpoint, r.audience, o.event_type, o.subject_email, o.payload::text, o.reason, o.attempts
                          FROM signal_outbox o JOIN signal_receivers r ON r.id = o.receiver_id
                         WHERE r.enabled AND o.next_attempt_at <= now() ORDER BY o.id LIMIT 20 FOR UPDATE OF o SKIP LOCKED
                        """).query((rs, i) -> new Due(rs.getLong(1), rs.getObject(2, UUID.class), rs.getString(3), rs.getString(4),
                        rs.getString(5), rs.getString(6), rs.getString(7), rs.getString(8), rs.getInt(9))).list();
                int ok = 0;
                for (Due d : due) {
                    String jti = UUID.randomUUID().toString();
                    int status;
                    String error = null;
                    try {
                        Map<String, Object> payload = json.readValue(d.payload(), Map.class);
                        status = post(d.endpoint(), sign(d.audience(), jti, d.type(), d.email(), payload, d.reason()));
                        if (status / 100 != 2) error = "Receiver answered HTTP " + status;
                    } catch (Exception e) {
                        status = 0;
                        error = e.getClass().getSimpleName() + (e.getMessage() == null ? "" : ": " + e.getMessage());
                    }
                    if (error == null) {
                        ok++;
                        db.sql("DELETE FROM signal_outbox WHERE id = ?").param(d.id()).update();
                        db.sql("UPDATE signal_receivers SET last_success_at = now(), delivered = delivered + 1 WHERE id = ?").param(d.receiverId()).update();
                        db.sql("INSERT INTO signal_log (receiver_id, jti, event_type, subject_email, reason, status) VALUES (?, ?, ?, ?, ?, ?)")
                                .params(d.receiverId(), jti, d.type(), d.email(), d.reason(), status).update();
                    } else {
                        db.sql("UPDATE signal_receivers SET last_error = ?, last_error_at = now() WHERE id = ?").params(truncate(error, 500), d.receiverId()).update();
                        if (d.attempts() + 1 >= MAX_ATTEMPTS) {
                            log.warn("Dropping signal {} for {} after {} attempts: {}", d.type(), d.email(), MAX_ATTEMPTS, error);
                            db.sql("DELETE FROM signal_outbox WHERE id = ?").param(d.id()).update();
                            db.sql("INSERT INTO signal_log (receiver_id, jti, event_type, subject_email, reason, status) VALUES (?, ?, ?, ?, ?, ?)")
                                    .params(d.receiverId(), jti, d.type(), d.email(), "Not delivered: " + truncate(error, 200), status).update();
                        } else {
                            long wait = Math.min(600, 5L << Math.min(d.attempts(), 7));
                            db.sql("UPDATE signal_outbox SET attempts = attempts + 1, next_attempt_at = now() + make_interval(secs => ?) WHERE id = ?")
                                    .params(wait, d.id()).update();
                        }
                    }
                }
                return due.isEmpty() ? -1 : ok;
            });
            if (n == null || n < 0) break;
            sent += n;
        }
        return sent;
    }

    /** A Security Event Token: one event, subject identified by email (SSF "sub_id"). */
    String sign(String audience, String jti, String type, String email, Map<String, Object> payload, String reason) {
        try {
            Map<String, Object> event = new LinkedHashMap<>(payload);
            event.put("event_timestamp", Instant.now().getEpochSecond());
            if (reason != null && !reason.isBlank()) event.put("reason_admin", Map.of("en", reason));
            JWTClaimsSet claims = new JWTClaimsSet.Builder()
                    .issuer(props.issuer().replaceAll("/+$", ""))
                    .audience(audience)
                    .issueTime(new Date())
                    .jwtID(jti)
                    .claim("sub_id", Map.of("format", "email", "email", email))
                    .claim("events", Map.of(type, event))
                    .build();
            RSAKey key = keys.active();
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID())
                    .type(new JOSEObjectType("secevent+jwt")).build(), claims);
            jwt.sign(new RSASSASigner(key));
            return jwt.serialize();
        } catch (Exception e) {
            throw new IllegalStateException("Couldn't sign the security event", e);
        }
    }

    int post(String endpoint, String set) {
        try {
            HttpRequest req = HttpRequest.newBuilder(URI.create(endpoint)).timeout(Duration.ofSeconds(10))
                    .header("Content-Type", "application/secevent+jwt").header("Accept", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(set)).build();
            return http.send(req, HttpResponse.BodyHandlers.discarding()).statusCode();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted", e);
        } catch (java.io.IOException e) {
            throw new IllegalStateException("Couldn't reach " + URI.create(endpoint).getHost() + " (" + e.getClass().getSimpleName() + ")", e);
        }
    }

    static Instant ts(java.sql.Timestamp t) {
        return t == null ? null : t.toInstant();
    }

    static String truncate(String s, int n) {
        return s == null || s.length() <= n ? s : s.substring(0, n);
    }
}
