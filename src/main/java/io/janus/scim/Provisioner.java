package io.janus.scim;

import io.janus.catalog.Catalog;
import io.janus.common.JanusProperties;
import io.janus.identity.Directory;
import io.janus.identity.Identity;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Pushes people and their app roles to downstream applications over SCIM 2.0.
 *
 * Jobs are rows in provisioning_jobs, claimed with FOR UPDATE SKIP LOCKED and a two-minute lease, so any
 * number of Janus instances can run this safely. A job always syncs the person's current state
 * (not the change that queued it), so retries and duplicate jobs are harmless. Network errors, 429 and
 * 5xx are retried with exponential backoff; other 4xx fail at once with the app's message.
 */
@Component
public class Provisioner {

    private static final Logger log = LoggerFactory.getLogger(Provisioner.class);

    record Job(long id, UUID appId, UUID identityId, String operation, int attempts) {}

    static final class RemoteException extends RuntimeException {
        final boolean retryable;
        RemoteException(String msg, boolean retryable) {
            super(msg);
            this.retryable = retryable;
        }
    }

    private final JdbcClient db;
    private final Catalog catalog;
    private final Directory directory;
    private final JsonMapper json;
    private final JanusProperties props;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    public Provisioner(JdbcClient db, Catalog catalog, Directory directory, JsonMapper json, JanusProperties props) {
        this.db = db;
        this.catalog = catalog;
        this.directory = directory;
        this.json = json;
        this.props = props;
    }

    @Scheduled(fixedDelayString = "${janus.provisioning.interval:5s}", initialDelayString = "PT10S")
    public void tick() {
        if (props.provisioning().enabled()) runOnce();
    }

    /** Processes due jobs. Returns how many were handled. */
    public int runOnce() {
        List<Job> jobs = db.sql("""
                UPDATE provisioning_jobs SET attempts = attempts + 1, next_attempt_at = now() + interval '2 minutes'
                 WHERE id IN (SELECT id FROM provisioning_jobs WHERE status = 'PENDING' AND next_attempt_at <= now()
                               ORDER BY id LIMIT 20 FOR UPDATE SKIP LOCKED)
                RETURNING id, app_id, identity_id, operation, attempts
                """).query((rs, i) -> new Job(rs.getLong(1), rs.getObject(2, UUID.class), rs.getObject(3, UUID.class),
                rs.getString(4), rs.getInt(5))).list();
        for (Job job : jobs) {
            try {
                String remoteId = sync(job);
                db.sql("UPDATE provisioning_jobs SET status = 'DONE', finished_at = now(), last_error = NULL, remote_id = ? WHERE id = ?")
                        .params(remoteId, job.id()).update();
            } catch (RemoteException e) {
                fail(job, e.getMessage(), e.retryable);
            } catch (IOException e) {
                fail(job, "Could not reach the app: " + e.getMessage(), true);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return jobs.size();
            } catch (RuntimeException e) {
                log.warn("Provisioning job {} failed", job.id(), e);
                fail(job, e.getMessage(), false);
            }
        }
        return jobs.size();
    }

    private void fail(Job job, String message, boolean retryable) {
        String msg = message == null ? "Unknown error" : message.length() > 1000 ? message.substring(0, 1000) : message;
        if (retryable && job.attempts() < props.provisioning().maxAttempts()) {
            long backoff = Math.min(3600, (long) Math.pow(2, job.attempts()) * 15);
            db.sql("UPDATE provisioning_jobs SET last_error = ?, next_attempt_at = now() + make_interval(secs => ?) WHERE id = ?")
                    .params(msg, backoff, job.id()).update();
        } else {
            db.sql("UPDATE provisioning_jobs SET status = 'FAILED', last_error = ?, finished_at = now() WHERE id = ?").params(msg, job.id()).update();
        }
    }

    /** Makes the app's account match the person's current state. Returns the app's id for the account. */
    String sync(Job job) throws IOException, InterruptedException {
        Catalog.Application app = catalog.app(job.appId());
        if (!app.provisioning() || app.scimBaseUrl() == null) throw new RemoteException("Provisioning is turned off for " + app.name(), false);
        String token = catalog.scimToken(app.id()).orElseThrow(() -> new RemoteException("No SCIM token for " + app.name(), false));
        Identity person = directory.get(job.identityId());
        List<String> roles = db.sql("""
                SELECT e.value FROM access_grants g JOIN entitlements e ON e.id = g.entitlement_id
                 WHERE g.identity_id = ? AND e.app_id = ? AND g.revoked_at IS NULL ORDER BY e.value
                """).params(person.id(), app.id()).query(String.class).list();
        boolean shouldBeActive = "UPSERT".equals(job.operation()) && person.active() && !roles.isEmpty();
        Optional<String> known = db.sql("SELECT remote_id FROM app_accounts WHERE app_id = ? AND identity_id = ?")
                .params(app.id(), person.id()).query(String.class).optional();

        if (!shouldBeActive) {
            if (known.isEmpty()) return null;   // never provisioned: nothing to deactivate
            ObjectNode patch = json.createObjectNode();
            patch.putArray("schemas").add("urn:ietf:params:scim:api:messages:2.0:PatchOp");
            ArrayNode ops = patch.putArray("Operations");
            ops.addObject().put("op", "replace").put("path", "active").put("value", false);
            ops.addObject().put("op", "replace").set("value", json.createObjectNode().set("roles", rolesNode(roles)));
            HttpResponse<String> r = send(app.scimBaseUrl() + "/Users/" + enc(known.get()), "PATCH", token, patch);
            if (r.statusCode() != 404) check(r, app.name());
            record(app.id(), person.id(), known.get(), false);
            return known.get();
        }

        JsonNode body = userResource(person, roles);
        String remoteId = known.orElse(null);
        if (remoteId == null) remoteId = findByUserName(app.scimBaseUrl(), token, person.username(), app.name());
        if (remoteId != null) {
            HttpResponse<String> r = send(app.scimBaseUrl() + "/Users/" + enc(remoteId), "PUT", token, body);
            if (r.statusCode() == 404) remoteId = null;
            else check(r, app.name());
        }
        if (remoteId == null) {
            HttpResponse<String> r = send(app.scimBaseUrl() + "/Users", "POST", token, body);
            check(r, app.name());
            remoteId = json.readTree(r.body()).path("id").asString(null);
            if (remoteId == null) throw new RemoteException(app.name() + " created the user but returned no id", false);
        }
        record(app.id(), person.id(), remoteId, true);
        return remoteId;
    }

    private String findByUserName(String base, String token, String userName, String appName) throws IOException, InterruptedException {
        String filter = URLEncoder.encode("userName eq \"" + userName.replace("\"", "\\\"") + "\"", StandardCharsets.UTF_8);
        HttpResponse<String> r = send(base + "/Users?filter=" + filter, "GET", token, null);
        check(r, appName);
        JsonNode resources = json.readTree(r.body()).path("Resources");
        return resources.isArray() && !resources.isEmpty() ? resources.get(0).path("id").asString(null) : null;
    }

    private void record(UUID appId, UUID identityId, String remoteId, boolean active) {
        db.sql("""
                INSERT INTO app_accounts (app_id, identity_id, remote_id, active) VALUES (?, ?, ?, ?)
                ON CONFLICT (app_id, identity_id) DO UPDATE SET remote_id = EXCLUDED.remote_id, active = EXCLUDED.active, synced_at = now()
                """).params(appId, identityId, remoteId, active).update();
    }

    JsonNode userResource(Identity i, List<String> roles) {
        ObjectNode n = json.createObjectNode();
        n.putArray("schemas").add(ScimServer.USER).add(ScimServer.ENTERPRISE);
        n.put("externalId", i.id().toString());
        n.put("userName", i.username());
        ObjectNode name = n.putObject("name");
        name.put("formatted", i.displayName());
        if (i.givenName() != null) name.put("givenName", i.givenName());
        if (i.familyName() != null) name.put("familyName", i.familyName());
        n.put("displayName", i.displayName());
        if (i.title() != null) n.put("title", i.title());
        n.put("active", true);
        n.putArray("emails").addObject().put("value", i.username()).put("type", "work").put("primary", true);
        n.set("roles", rolesNode(roles));
        ObjectNode ent = n.putObject(ScimServer.ENTERPRISE);
        if (i.employeeId() != null) ent.put("employeeNumber", i.employeeId());
        if (i.department() != null) ent.put("department", i.department());
        return n;
    }

    private ArrayNode rolesNode(List<String> roles) {
        ArrayNode a = json.createArrayNode();
        roles.forEach(r -> a.addObject().put("value", r).put("type", "entitlement"));
        return a;
    }

    private HttpResponse<String> send(String url, String method, String token, JsonNode body) throws IOException, InterruptedException {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(15))
                .header("Authorization", "Bearer " + token).header("Accept", "application/scim+json");
        if (body != null) {
            b.header("Content-Type", "application/scim+json").method(method, HttpRequest.BodyPublishers.ofString(json.writeValueAsString(body)));
        } else {
            b.method(method, HttpRequest.BodyPublishers.noBody());
        }
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    private void check(HttpResponse<String> r, String appName) {
        int s = r.statusCode();
        if (s >= 200 && s < 300) return;
        String detail;
        try {
            detail = json.readTree(r.body()).path("detail").asString(r.body());
        } catch (RuntimeException e) {
            detail = r.body();
        }
        if (detail != null && detail.length() > 300) detail = detail.substring(0, 300);
        throw new RemoteException(appName + " answered " + s + ": " + detail, s == 429 || s >= 500);
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    public record JobView(long id, String appName, String identityName, String operation, String status, int attempts,
                          String lastError, java.time.Instant createdAt, java.time.Instant finishedAt) {}

    public List<JobView> recent(String status) {
        return db.sql("""
                SELECT j.id, a.name, i.display_name, j.operation, j.status, j.attempts, j.last_error, j.created_at, j.finished_at
                  FROM provisioning_jobs j JOIN applications a ON a.id = j.app_id JOIN identities i ON i.id = j.identity_id
                 WHERE (?::text IS NULL OR j.status = ?::text) ORDER BY j.id DESC LIMIT 100
                """).params(status, status).query((rs, i) -> new JobView(rs.getLong(1), rs.getString(2), rs.getString(3), rs.getString(4),
                rs.getString(5), rs.getInt(6), rs.getString(7), rs.getTimestamp(8).toInstant(),
                rs.getTimestamp(9) == null ? null : rs.getTimestamp(9).toInstant())).list();
    }

    public int retryFailed(UUID appId) {
        return db.sql("""
                UPDATE provisioning_jobs SET status = 'PENDING', attempts = 0, next_attempt_at = now(), finished_at = NULL
                 WHERE status = 'FAILED' AND (?::uuid IS NULL OR app_id = ?::uuid)
                """).params(appId, appId).update();
    }
}
