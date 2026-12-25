package io.janus.threat;

import io.janus.common.ApiException;
import io.janus.common.Audit;
import io.janus.common.Audit.Actor;
import io.janus.common.Crypto;
import io.janus.common.JanusProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Streams Janus's security events to SIEMs: sign-ins, the audit trail, workload tokens, events from connected
 * systems (Rampart), detection alerts and incident updates.
 *
 * Database triggers put a reference to every new event in an outbox for each enabled destination, in the same
 * transaction as the event, so an event can't be written without being queued. {@link #deliver()} sends them in
 * order, in batches, and only removes them once the destination has accepted them: delivery is at least once,
 * and a SIEM that is down for an hour receives the hour's events when it comes back.
 *
 * Splunk: HTTP Event Collector (/services/collector/event, "Authorization: Splunk <token>"), one sourcetype per
 * kind of event. Anything else: a JSON array POSTed to a webhook, signed with HMAC-SHA256 so the receiver can
 * check it came from Janus and wasn't replayed.
 */
@Service
public class Siem {

    private static final Logger log = LoggerFactory.getLogger(Siem.class);
    static final int BATCH = 200;

    public record Destination(UUID id, String name, String kind, String url, String splunkIndex, boolean enabled, Instant createdAt,
                              Instant lastSuccessAt, String lastError, Instant lastErrorAt, long delivered, long backlog, Instant oldestPending) {}

    private final JdbcClient db;
    private final JsonMapper json;
    private final Crypto crypto;
    private final Ocsf ocsf;
    private final Audit audit;
    private final JanusProperties props;
    private final SecurityProperties security;
    private final TransactionTemplate tx;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    public Siem(JdbcClient db, JsonMapper json, Crypto crypto, Ocsf ocsf, Audit audit, JanusProperties props, SecurityProperties security,
                TransactionTemplate tx) {
        this.db = db;
        this.json = json;
        this.crypto = crypto;
        this.ocsf = ocsf;
        this.audit = audit;
        this.props = props;
        this.security = security;
        this.tx = tx;
    }

    // ------------------------------------------------------------------ destinations
    public List<Destination> destinations() {
        return db.sql("""
                SELECT d.id, d.name, d.kind, d.url, d.splunk_index, d.enabled, d.created_at, d.last_success_at, d.last_error, d.last_error_at,
                       d.delivered, (SELECT count(*) FROM siem_outbox o WHERE o.destination_id = d.id),
                       (SELECT min(o.created_at) FROM siem_outbox o WHERE o.destination_id = d.id)
                  FROM siem_destinations d ORDER BY d.name
                """).query((rs, i) -> new Destination(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3), rs.getString(4),
                rs.getString(5), rs.getBoolean(6), rs.getTimestamp(7).toInstant(), Signals.ts(rs.getTimestamp(8)), rs.getString(9),
                Signals.ts(rs.getTimestamp(10)), rs.getLong(11), rs.getLong(12), Signals.ts(rs.getTimestamp(13)))).list();
    }

    public Destination destination(UUID id) {
        return destinations().stream().filter(d -> d.id().equals(id)).findFirst().orElseThrow(() -> ApiException.notFound("Destination"));
    }

    /** secret: the HEC token or webhook signing secret; null on update keeps the current one. */
    @Transactional
    public Destination save(UUID id, String name, String kind, String url, String secret, String splunkIndex, boolean enabled, Actor actor) {
        if (name == null || name.isBlank()) throw ApiException.badRequest("NAME_REQUIRED", "A destination needs a name");
        if (!List.of("SPLUNK_HEC", "WEBHOOK").contains(kind)) throw ApiException.badRequest("INVALID_KIND", "Kind is SPLUNK_HEC or WEBHOOK");
        Endpoints.check(url, security.allowHttp());
        String endpoint = url.strip().replaceAll("/+$", "");
        if ("SPLUNK_HEC".equals(kind) && !endpoint.endsWith("/services/collector/event")) endpoint += "/services/collector/event";
        if (splunkIndex != null && !splunkIndex.isBlank() && !splunkIndex.strip().matches("[a-z0-9_][a-z0-9_-]{0,79}")) {
            throw ApiException.badRequest("INVALID_INDEX", "Splunk index names are lowercase letters, digits, - and _");
        }
        String index = "SPLUNK_HEC".equals(kind) && splunkIndex != null && !splunkIndex.isBlank() ? splunkIndex.strip() : null;
        UUID did = id == null ? UUID.randomUUID() : id;
        if (id == null) {
            if (secret == null || secret.isBlank()) throw ApiException.badRequest("SECRET_REQUIRED", "SPLUNK_HEC".equals(kind)
                    ? "Paste the HTTP Event Collector token" : "Enter a signing secret of at least 32 characters");
            if ("WEBHOOK".equals(kind) && secret.strip().length() < 32) throw ApiException.badRequest("SECRET_TOO_SHORT", "Use a signing secret of at least 32 characters");
            db.sql("INSERT INTO siem_destinations (id, name, kind, url, secret, splunk_index, enabled) VALUES (?, ?, ?, ?, ?, ?, ?)")
                    .params(did, name.strip(), kind, endpoint, crypto.encrypt(secret.strip()), index, enabled).update();
        } else {
            Destination before = destination(id);
            if (!before.kind().equals(kind)) throw ApiException.badRequest("KIND_FIXED", "Create a new destination to change its kind");
            db.sql("UPDATE siem_destinations SET name = ?, url = ?, splunk_index = ?, enabled = ? WHERE id = ?")
                    .params(name.strip(), endpoint, index, enabled, did).update();
            if (secret != null && !secret.isBlank()) {
                db.sql("UPDATE siem_destinations SET secret = ? WHERE id = ?").params(crypto.encrypt(secret.strip()), did).update();
            }
        }
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("kind", kind);
        details.put("url", endpoint);
        details.put("enabled", enabled);
        details.put("secretChanged", secret != null && !secret.isBlank());
        audit.record(actor, id == null ? "siem.destination_created" : "siem.destination_updated", "siem_destination", did, name, details);
        return destination(did);
    }

    @Transactional
    public void delete(UUID id, Actor actor) {
        Destination d = destination(id);
        db.sql("DELETE FROM siem_destinations WHERE id = ?").param(id).update();
        audit.record(actor, "siem.destination_deleted", "siem_destination", id, d.name(), Map.of("undelivered", d.backlog()));
    }

    /** Sends one test event now. Returns the HTTP status and the first part of the answer. */
    public Map<String, Object> test(UUID id, Actor actor) {
        Destination d = destination(id);
        Map<String, Object> body = Ocsf.base(6003, "API Activity", 6, "Application Activity", 99, "Test", new java.sql.Timestamp(System.currentTimeMillis()),
                "Janus", "test:" + UUID.randomUUID());
        body.put("severity_id", 1);
        body.put("severity", "Informational");
        body.put("message", "Test event from Janus. If you can read this in your SIEM, the destination works.");
        body.put("actor", Map.of("user", Ocsf.user(actor.name(), actor.id(), 1)));
        Ocsf.Event e = new Ocsf.Event("test", "0", "janus:audit", System.currentTimeMillis(), body);
        Map<String, Object> result = new LinkedHashMap<>();
        try {
            HttpResponse<String> r = send(d.id(), d.kind(), d.url(), d.splunkIndex(), List.of(e));
            result.put("status", r.statusCode());
            result.put("ok", r.statusCode() / 100 == 2);
            result.put("response", Signals.truncate(r.body(), 300));
        } catch (Exception ex) {
            result.put("status", 0);
            result.put("ok", false);
            result.put("response", "Couldn't connect: " + ex.getClass().getSimpleName() + (ex.getMessage() == null ? "" : " " + ex.getMessage()));
        }
        audit.record(actor, "siem.destination_tested", "siem_destination", id, d.name(), Map.of("status", result.get("status")));
        return result;
    }

    // ------------------------------------------------------------------ delivery
    record Ref(long id, String source, String sourceId, int attempts) {}

    /** Sends due events to every enabled destination. Returns how many were accepted. */
    public int deliver() {
        int total = 0;
        for (Destination d : destinations()) {
            if (!d.enabled()) continue;
            for (int round = 0; round < 20; round++) {
                Integer n = tx.execute(s -> deliverBatch(d));
                if (n == null || n <= 0) break;
                total += n;
                if (n < BATCH) break;
            }
        }
        return total;
    }

    private int deliverBatch(Destination d) {
        List<Ref> refs = db.sql("""
                SELECT id, source, source_id, attempts FROM siem_outbox WHERE destination_id = ? AND next_attempt_at <= now()
                 ORDER BY id LIMIT ? FOR UPDATE SKIP LOCKED
                """).params(d.id(), BATCH).query((rs, i) -> new Ref(rs.getLong(1), rs.getString(2), rs.getString(3), rs.getInt(4))).list();
        if (refs.isEmpty()) return 0;
        Long[] ids = refs.stream().map(Ref::id).toArray(Long[]::new);
        List<Ocsf.Event> events = ocsf.load(refs.stream().map(r -> new String[]{r.source(), r.sourceId()}).toList());
        String error = null;
        if (!events.isEmpty()) {
            try {
                HttpResponse<String> r = send(d.id(), d.kind(), d.url(), d.splunkIndex(), events);
                if (r.statusCode() / 100 != 2) error = "HTTP " + r.statusCode() + ": " + Signals.truncate(r.body(), 200);
            } catch (Exception e) {
                error = e.getClass().getSimpleName() + (e.getMessage() == null ? "" : ": " + e.getMessage());
            }
        }
        if (error == null) {
            db.sql("DELETE FROM siem_outbox WHERE id = ANY(?)").param(ids).update();
            db.sql("UPDATE siem_destinations SET last_success_at = now(), delivered = delivered + ? WHERE id = ?").params(events.size(), d.id()).update();
            return refs.size();
        }
        int attempts = refs.stream().mapToInt(Ref::attempts).max().orElse(0);
        long wait = Math.min(300, 2L << Math.min(attempts, 8));
        db.sql("UPDATE siem_outbox SET attempts = attempts + 1, next_attempt_at = now() + make_interval(secs => ?) WHERE id = ANY(?)").params(wait, ids).update();
        db.sql("UPDATE siem_destinations SET last_error = ?, last_error_at = now() WHERE id = ?").params(Signals.truncate(error, 500), d.id()).update();
        log.warn("SIEM destination {} refused {} events (retrying in {}s): {}", d.name(), refs.size(), wait, error);
        return -1;
    }

    HttpResponse<String> send(UUID id, String kind, String url, String index, List<Ocsf.Event> events) throws Exception {
        String secret = crypto.decrypt(db.sql("SELECT secret FROM siem_destinations WHERE id = ?").param(id).query(String.class).single());
        HttpRequest.Builder req = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(15));
        String body;
        if ("SPLUNK_HEC".equals(kind)) {
            String host = URI.create(props.issuer()).getHost();
            StringBuilder sb = new StringBuilder();
            for (Ocsf.Event e : events) {
                Map<String, Object> hec = new LinkedHashMap<>();
                hec.put("time", e.timeMillis() / 1000.0);
                hec.put("host", host);
                hec.put("source", "janus");
                hec.put("sourcetype", e.sourcetype());
                if (index != null) hec.put("index", index);
                hec.put("event", e.body());
                sb.append(json.writeValueAsString(hec)).append('\n');
            }
            body = sb.toString();
            req.header("Authorization", "Splunk " + secret).header("Content-Type", "application/json");
        } else {
            body = json.writeValueAsString(events.stream().map(e -> {
                Map<String, Object> m = new LinkedHashMap<>(e.body());
                m.put("sourcetype", e.sourcetype());
                return m;
            }).toList());
            String ts = String.valueOf(Instant.now().getEpochSecond());
            req.header("Content-Type", "application/json").header("X-Janus-Timestamp", ts)
                    .header("X-Janus-Signature", "v1=" + hmac(secret, ts + "." + body));
        }
        return http.send(req.POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8)).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    /** HMAC-SHA256 hex, as receivers should compute it over "timestamp.body". */
    public static String hmac(String secret, String message) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal(message.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
