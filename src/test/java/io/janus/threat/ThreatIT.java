package io.janus.threat;

import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import io.janus.identity.Identity;
import io.janus.support.Browser;
import io.janus.support.IntegrationTest;
import io.janus.workload.Workloads;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

/** Threat detection and response, the SIEM feed, Shared Signals out and security events in. */
class ThreatIT extends IntegrationTest {

    static final JsonMapper JSON = JsonMapper.builder().build();
    static final UUID INGEST_SCOPE = UUID.fromString("00000000-0000-4000-8000-00000000050d");

    @Autowired Detections detections;
    @Autowired Incidents incidents;
    @Autowired Siem siem;
    @Autowired Signals signals;
    @Autowired Workloads workloads;

    /** A tiny HTTP server that records what it's sent and answers with the next status in line. */
    static class Fake implements AutoCloseable {
        final HttpServer server;
        final List<Map<String, String>> requests = Collections.synchronizedList(new ArrayList<>());
        final List<Integer> statuses = Collections.synchronizedList(new ArrayList<>());

        Fake(int... statuses) throws Exception {
            for (int s : statuses) this.statuses.add(s);
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/", ex -> {
                String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                requests.add(Map.of("path", ex.getRequestURI().getPath(), "body", body,
                        "authorization", String.valueOf(ex.getRequestHeaders().getFirst("Authorization")),
                        "contentType", String.valueOf(ex.getRequestHeaders().getFirst("Content-Type")),
                        "signature", String.valueOf(ex.getRequestHeaders().getFirst("X-Janus-Signature")),
                        "timestamp", String.valueOf(ex.getRequestHeaders().getFirst("X-Janus-Timestamp"))));
                int status = this.statuses.size() > 1 ? this.statuses.removeFirst() : this.statuses.getFirst();
                byte[] out = status / 100 == 2 ? "{\"text\":\"Success\",\"code\":0}".getBytes() : "{\"text\":\"Server is busy\",\"code\":9}".getBytes();
                ex.sendResponseHeaders(status, out.length);
                ex.getResponseBody().write(out);
                ex.close();
            });
            server.start();
        }

        String url(String path) {
            return "http://127.0.0.1:" + server.getAddress().getPort() + path;
        }

        @Override
        public void close() {
            server.stop(0);
        }
    }

    final List<Fake> fakes = new ArrayList<>();

    Fake fake(int... statuses) throws Exception {
        Fake f = new Fake(statuses);
        fakes.add(f);
        return f;
    }

    @AfterEach
    void stop() {
        fakes.forEach(Fake::close);
        db.sql("UPDATE signal_receivers SET enabled = false").update();
        db.sql("DELETE FROM siem_destinations").update();
    }

    /** Receives Security Event Tokens like Rampart does; returns their verified claims. */
    Fake receiver() throws Exception {
        db.sql("UPDATE signal_receivers SET enabled = false").update();
        Fake f = fake(202);
        signals.saveReceiver(null, unique("receiver"), null, f.url("/ssf/events"), "https://rampart.test", true, TEST);
        return f;
    }

    List<Map<String, Object>> events(Fake receiver, String email) throws Exception {
        signals.deliver();
        JWKSet keys = JWKSet.parse(browser().get("/oauth2/jwks").body());
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, String> r : receiver.requests) {
            assertThat(r.get("contentType")).isEqualTo("application/secevent+jwt");
            SignedJWT jwt = SignedJWT.parse(r.get("body"));
            assertThat(jwt.getHeader().getType().toString()).isEqualTo("secevent+jwt");
            RSAKey key = (RSAKey) keys.getKeyByKeyId(jwt.getHeader().getKeyID());
            assertThat(jwt.verify(new RSASSAVerifier(key))).isTrue();
            Map<String, Object> claims = jwt.getJWTClaimsSet().getClaims();
            assertThat(claims.get("aud")).isEqualTo(List.of("https://rampart.test"));
            @SuppressWarnings("unchecked") Map<String, Object> sub = (Map<String, Object>) claims.get("sub_id");
            if (email.equals(sub.get("email"))) out.add(claims);
        }
        return out;
    }

    static List<String> types(List<Map<String, Object>> sets) {
        List<String> t = new ArrayList<>();
        for (var s : sets) {
            @SuppressWarnings("unchecked") Map<String, Object> ev = (Map<String, Object>) s.get("events");
            t.addAll(ev.keySet());
        }
        return t;
    }

    static String ip() {
        return "198.18." + (int) (Math.random() * 200 + 1) + "." + (int) (Math.random() * 200 + 1);
    }

    Browser.Res login(String ip, String username, String password) {
        return browser().header("X-Forwarded-For", ip).postJson("/api/session/login", Map.of("username", username, "password", password));
    }

    void insertSignIn(Identity who, String result, String ip, String country, Instant at) {
        db.sql("""
                INSERT INTO sign_in_events (identity_id, username, ip, result, reason, risk, method, country, at)
                VALUES (?, ?, ?, ?, ?, 'LOW', 'PASSWORD', ?, ?)
                """).params(who.id(), who.username(), ip, result, "SUCCESS".equals(result) ? null : "Wrong username or password", country,
                java.sql.Timestamp.from(at)).update();
    }

    Incidents.Incident incidentAbout(String subjectKey) {
        return incidents.list("", null, null, 500).stream().filter(i -> i.subjectKey().equals(subjectKey)).findFirst().orElseThrow();
    }

    // ================================================================== detection and response
    @Test
    void passwordSprayingOpensAnIncidentAndBlocksTheAddressAtSignIn() {
        String attacker = ip();
        List<Identity> victims = new ArrayList<>();
        for (int i = 0; i < 6; i++) {
            Identity v = person("Sales", null);
            victims.add(v);
            assertThat(login(attacker, v.username(), "Winter2026!").status()).isEqualTo(401);
        }
        detections.scan();

        Incidents.Incident inc = incidentAbout(attacker);
        assertThat(inc.subjectType()).isEqualTo("IP");
        assertThat(inc.severity()).isEqualTo("HIGH");
        assertThat(inc.status()).isEqualTo("CONTAINED");                 // the automatic block contained it
        assertThat(inc.techniques()).contains("T1110.003");
        var detail = incidents.detail(inc.id());
        assertThat(detail.timeline()).extracting(Incidents.TimelineEvent::text).anyMatch(t -> t.startsWith("Blocked " + attacker));
        assertThat(detail.alerts().getFirst().summary()).contains("6 accounts");

        // Even the right password is refused from that address now, before the password is checked.
        Browser.Res r = login(attacker, victims.getFirst().username(), PASSWORD);
        assertProblem(r, 403, "BLOCKED_BY_POLICY");
        assertThat(login(ip(), victims.getFirst().username(), PASSWORD).status()).isEqualTo(200);

        // Scanning again doesn't repeat the alert.
        detections.scan();
        assertThat(incidents.detail(inc.id()).alerts()).hasSize(1);
    }

    @Test
    void impossibleTravelSignsThePersonOutEverywhereRaisesTheirRiskAndTellsConnectedApps() throws Exception {
        Fake rampart = receiver();
        Identity p = person("Finance", null);
        Browser session = signIn(p, null);
        assertThat(session.get("/api/session").json().get("authenticated").asBoolean()).isTrue();

        // The geolocation header from the proxy is recorded with the sign-in.
        Identity q = person("Finance", null);
        browser().header("X-Test-Country", "in").header("X-Forwarded-For", "203.0.113.9")
                .postJson("/api/session/login", Map.of("username", q.username(), "password", PASSWORD));
        assertThat(db.sql("SELECT country FROM sign_in_events WHERE identity_id = ? ORDER BY id DESC LIMIT 1").param(q.id())
                .query(String.class).single()).isEqualTo("IN");

        // India, then the United States 40 minutes later.
        insertSignIn(p, "SUCCESS", "203.0.113.9", "IN", Instant.now().minusSeconds(2400));
        insertSignIn(p, "SUCCESS", "192.0.2.77", "US", Instant.now().minusSeconds(10));
        detections.scan();

        Incidents.Incident inc = incidentAbout(p.id().toString());
        assertThat(inc.rules()).contains("Impossible travel");
        assertThat(inc.status()).isEqualTo("CONTAINED");
        Incidents.Alert alert = incidents.alerts(inc.id(), null, 10).getFirst();
        assertThat(alert.summary()).contains("IN then US");
        assertThat(((Map<?, ?>) alert.evidence()).get("speedKmh")).isInstanceOf(Number.class);

        // Signed out everywhere, here and (through Shared Signals) in connected apps.
        assertThat(session.get("/api/session").json().get("authenticated").asBoolean()).isFalse();
        var sets = events(rampart, p.username());
        assertThat(types(sets)).contains(Signals.SESSION_REVOKED, Signals.RISK_LEVEL_CHANGE);
        @SuppressWarnings("unchecked") var risk = (Map<String, Object>) ((Map<String, Object>) sets.stream()
                .filter(s -> ((Map<?, ?>) s.get("events")).containsKey(Signals.RISK_LEVEL_CHANGE)).findFirst().orElseThrow().get("events"))
                .get(Signals.RISK_LEVEL_CHANGE);
        assertThat(risk.get("current_level")).isEqualTo("HIGH");
        assertThat(risk.get("previous_level")).isEqualTo("LOW");

        // Zero Trust: every new sign-in is now high risk, with the incident as the reason.
        login(ip(), p.username(), PASSWORD);
        var last = db.sql("SELECT risk FROM sign_in_events WHERE identity_id = ? ORDER BY id DESC LIMIT 1").param(p.id()).query(String.class).single();
        assertThat(last).isEqualTo("HIGH");

        // Resolving it brings the risk back down, and connected apps hear that too.
        Identity analyst = admin();
        incidents.setStatus(inc.id(), "RESOLVED", "TRUE_POSITIVE", "Password reset with the employee on a call", new io.janus.common.Audit.Actor(analyst.id(), analyst.username()));
        rampart.requests.clear();
        var after = events(rampart, p.username());
        assertThat(after).anySatisfy(s -> assertThat(((Map<?, ?>) ((Map<?, ?>) s.get("events")).get(Signals.RISK_LEVEL_CHANGE)).get("current_level")).isEqualTo("LOW"));
        assertThat(incidents.identityRisk(p.id()).level()).isEqualTo("LOW");
    }

    @Test
    void analystsTriageContainAndResolveThroughTheApi() {
        Identity admin = admin();
        String secret = enrollMfa(admin);
        Browser console = signIn(admin, secret);
        Identity suspect = person("Engineering", null);
        for (int i = 0; i < 9; i++) login("192.0.2.200", suspect.username(), "guess-" + i);
        detections.scan();
        Incidents.Incident inc = incidentAbout(suspect.id().toString());
        assertThat(inc.status()).isEqualTo("NEW");
        assertThat(inc.ackDueAt()).isEqualTo(inc.openedAt().plus(Incidents.ackTarget("MEDIUM")));

        // Assigning acknowledges it.
        Browser.Res r = console.postJson("/api/admin/security/incidents/" + inc.id() + "/assign", Map.of());
        assertThat(r.status()).as(r.body()).isEqualTo(200);
        assertThat(r.json().get("incident").get("status").asString()).isEqualTo("INVESTIGATING");
        assertThat(r.json().get("incident").get("assigneeName").asString()).isEqualTo(admin.displayName());

        // Can't block your own address, or a trusted network.
        r = console.postJson("/api/admin/security/incidents/" + inc.id() + "/actions", Map.of("action", "BLOCK_IP", "ip", "127.0.0.1"));
        assertProblem(r, 409, "CANT_BLOCK_IP");

        r = console.postJson("/api/admin/security/incidents/" + inc.id() + "/actions", Map.of("action", "SUSPEND_IDENTITY"));
        assertThat(r.status()).as(r.body()).isEqualTo(200);
        assertThat(r.json().get("incident").get("status").asString()).isEqualTo("CONTAINED");
        assertThat(directory.get(suspect.id()).status()).isEqualTo("SUSPENDED");

        // Resolving needs a verdict and a note.
        r = console.postJson("/api/admin/security/incidents/" + inc.id() + "/status", Map.of("status", "RESOLVED"));
        assertProblem(r, 400, "RESOLUTION_REQUIRED");
        r = console.postJson("/api/admin/security/incidents/" + inc.id() + "/status",
                Map.of("status", "RESOLVED", "resolution", "TRUE_POSITIVE", "note", "Confirmed with the user; password reset"));
        assertThat(r.status()).as(r.body()).isEqualTo(200);
        assertThat(r.json().get("incident").get("resolution").asString()).isEqualTo("TRUE_POSITIVE");
        assertThat(db.sql("SELECT count(*) FROM audit_events WHERE action = 'incident.status_changed' AND target_id = ?").param(inc.id().toString())
                .query(Long.class).single()).isEqualTo(1);

        // Auditors can read the security console but not act.
        Identity auditor = person("Risk", null);
        directory.setConsoleRole(auditor.id(), "AUDITOR", TEST);
        Browser ab = signIn(directory.get(auditor.id()), null);
        assertThat(ab.get("/api/admin/security/overview").status()).isEqualTo(200);
        assertThat(ab.postJson("/api/admin/security/detections/scan", Map.of()).status()).isEqualTo(403);
    }

    // ================================================================== SIEM
    @Test
    void splunkReceivesEveryEventInOcsfShapeAndNothingIsLostWhileItIsDown() throws Exception {
        db.sql("DELETE FROM siem_destinations").update();
        Fake splunk = fake(503, 200);
        var d = siem.save(null, unique("Splunk"), "SPLUNK_HEC", splunk.url(""), "11111111-2222-3333-4444-555555555555", "identity", true, TEST);
        assertThat(d.url()).endsWith("/services/collector/event");

        Identity p = person("Support", null);
        login("192.0.2.10", p.username(), "wrong-password-1");
        assertThat(siem.destination(d.id()).backlog()).isGreaterThan(0);

        assertThat(siem.deliver()).isZero();                              // Splunk is busy: kept, retried later
        var after = siem.destination(d.id());
        assertThat(after.lastError()).contains("503");
        assertThat(after.backlog()).isGreaterThan(0);

        db.sql("UPDATE siem_outbox SET next_attempt_at = now() WHERE destination_id = ?").param(d.id()).update();
        assertThat(siem.deliver()).isGreaterThan(0);
        assertThat(siem.destination(d.id()).backlog()).isZero();

        Map<String, String> req = splunk.requests.getLast();
        assertThat(req.get("path")).isEqualTo("/services/collector/event");
        assertThat(req.get("authorization")).isEqualTo("Splunk 11111111-2222-3333-4444-555555555555");
        JsonNode failure = null;
        for (String line : req.get("body").split("\n")) {
            JsonNode hec = JSON.readTree(line);
            assertThat(hec.get("index").asString()).isEqualTo("identity");
            if ("janus:authentication".equals(hec.get("sourcetype").asString())
                    && p.username().equals(hec.get("event").get("user").get("name").asString())) failure = hec;
        }
        assertThat(failure).as("the failed sign-in reached Splunk").isNotNull();
        JsonNode ev = failure.get("event");
        assertThat(ev.get("class_uid").asInt()).isEqualTo(3002);
        assertThat(ev.get("status").asString()).isEqualTo("Failure");
        assertThat(ev.get("src_endpoint").get("ip").asString()).isEqualTo("192.0.2.10");
        assertThat(ev.get("metadata").get("product").get("name").asString()).isEqualTo("Janus");
    }

    @Test
    void webhookDestinationsAreSignedAndCarryFindings() throws Exception {
        db.sql("DELETE FROM siem_destinations").update();
        Fake hook = fake(200);
        String secret = "a-webhook-signing-secret-of-plenty-length";
        siem.save(null, unique("SOAR webhook"), "WEBHOOK", hook.url("/hooks/janus"), secret, null, true, TEST);

        String attacker = ip();
        for (int i = 0; i < 5; i++) login(attacker, person("Ops", null).username(), "Spring2026!");
        detections.scan();
        siem.deliver();

        boolean finding = false;
        for (Map<String, String> r : hook.requests) {
            assertThat(r.get("signature")).isEqualTo("v1=" + Siem.hmac(secret, r.get("timestamp") + "." + r.get("body")));
            for (JsonNode e : JSON.readTree(r.get("body"))) {
                if (e.get("class_uid").asInt() == 2004 && e.toString().contains(attacker)) {
                    finding = true;
                    assertThat(e.get("finding_info").get("attacks").get(0).get("technique").get("uid").asString()).isEqualTo("T1110.003");
                    assertThat(e.get("severity").asString()).isEqualTo("High");
                }
            }
        }
        assertThat(finding).as("a Detection Finding for the spray was sent").isTrue();
    }

    @Test
    void outboundEndpointsMustBeHttpsExceptOnThisMachine() {
        var e = org.assertj.core.api.Assertions.catchThrowableOfType(io.janus.common.ApiException.class,
                () -> siem.save(null, unique("x"), "SPLUNK_HEC", "http://splunk.example.com:8088", "t", null, true, TEST));
        assertThat(e.code()).isEqualTo("HTTPS_REQUIRED");
        e = org.assertj.core.api.Assertions.catchThrowableOfType(io.janus.common.ApiException.class,
                () -> signals.saveReceiver(null, unique("x"), null, "http://rampart.example.com/ssf/events", null, true, TEST));
        assertThat(e.code()).isEqualTo("HTTPS_REQUIRED");
    }

    // ================================================================== events in
    Workloads.Created forwarder(boolean withScope) {
        Identity owner = person("Security", null);
        var w = workloads.create(new Workloads.Input(unique("Rampart forwarder"), "INTEGRATION", "Sends Rampart's audit trail to Janus",
                "PRODUCTION", owner.id(), null, false, null, null, null, null, null), TEST);
        if (withScope) workloads.grant(w.workload().id(), INGEST_SCOPE, "Feeds privileged-access events into detection", null, TEST);
        return w;
    }

    String token(Workloads.Created w, String scope) {
        String basic = "Basic " + Base64.getEncoder().encodeToString((w.workload().clientId() + ":" + w.clientSecret()).getBytes());
        Browser.Res r = browser().postForm("/oauth2/token", Map.of("grant_type", "client_credentials", "scope", scope), "Authorization", basic);
        assertThat(r.status()).as(r.body()).isEqualTo(200);
        return r.json().get("access_token").asString();
    }

    Browser.Res send(String token, Object body) {
        Browser b = browser();
        if (token != null) b.header("Authorization", "Bearer " + token);
        return b.postJson("/signals/v1/events", body);
    }

    static Map<String, Object> reveal(String id, String actor, Instant at) {
        return Map.of("id", id, "at", at.toString(), "type", "secret.revealed", "actor", actor, "ip", "10.0.0.5",
                "target", "orders-db admin", "details", Map.of("safe", "Production databases"));
    }

    @Test
    void connectedSystemsSendEventsWithAWorkloadTokenAndRevealsByPeopleUnderInvestigationAreCritical() throws Exception {
        Fake rampart = receiver();
        var w = forwarder(true);
        String token = token(w, EventIngest.SCOPE);
        Identity p = person("Engineering", null);
        Browser session = signIn(p, null);

        // Someone is already under investigation (a medium incident about them)...
        Detections.Rule brute = detections.rule("brute_force");
        incidents.raise(brute, new Incidents.Hit("brute_force", "IDENTITY", p.id().toString(), p.displayName(), p.id(), null, null,
                "9 wrong passwords", Map.of()));
        // ...and then reveals a production database password in Rampart.
        String id = "rampart-" + UUID.randomUUID();
        Browser.Res r = send(token, Map.of("source", "rampart", "events", List.of(reveal(id, p.username(), Instant.now()))));
        assertThat(r.status()).as(r.body()).isEqualTo(202);
        assertThat(r.json().get("accepted").asInt()).isEqualTo(1);
        // Retries are harmless.
        r = send(token, Map.of("source", "rampart", "events", List.of(reveal(id, p.username(), Instant.now()))));
        assertThat(r.json().get("duplicates").asInt()).isEqualTo(1);

        detections.scan();
        Incidents.Incident inc = incidentAbout(p.id().toString());
        assertThat(inc.severity()).isEqualTo("CRITICAL");
        assertThat(inc.rules()).contains("Privileged password revealed by a person under investigation");
        assertThat(session.get("/api/session").json().get("authenticated").asBoolean()).isFalse();
        assertThat(types(events(rampart, p.username()))).contains(Signals.SESSION_REVOKED);
    }

    @Test
    void theEventsApiOnlyTakesLiveTokensWithTheRightScope() {
        assertProblem(send(null, Map.of("source", "rampart", "events", List.of())), 401, "TOKEN_REQUIRED");
        assertProblem(send("not-a-token", Map.of("source", "rampart", "events", List.of())), 401, "INVALID_TOKEN");

        // A workload that holds some other scope.
        App app = app("NORMAL", "viewer");
        var other = workloads.createScope(app.id(), "reports.read", "Read reports", "LOW", null, TEST);
        var w = forwarder(false);
        workloads.grant(w.workload().id(), other.id(), "Reads reports", null, TEST);
        assertProblem(send(token(w, other.name()), Map.of("source", "rampart", "events", List.of())), 403, "INSUFFICIENT_SCOPE");

        // The kill switch works here immediately, even though the token hasn't expired.
        var f = forwarder(true);
        String token = token(f, EventIngest.SCOPE);
        assertThat(send(token, Map.of("source", "rampart", "events", List.of())).status()).isEqualTo(202);
        workloads.suspend(f.workload().id(), "Secret found in a public repository", TEST);
        assertProblem(send(token, Map.of("source", "rampart", "events", List.of())), 401, "TOKEN_REVOKED");
    }

    @Test
    void aBlockedAddressCantGetWorkloadTokensEither() {
        var w = forwarder(true);
        String attacker = ip();
        db.sql("INSERT INTO blocked_ips (ip, reason, created_by) VALUES (?, 'test', 'test')").param(attacker).update();
        String basic = "Basic " + Base64.getEncoder().encodeToString((w.workload().clientId() + ":" + w.clientSecret()).getBytes());
        Browser.Res r = browser().header("X-Forwarded-For", attacker)
                .postForm("/oauth2/token", Map.of("grant_type", "client_credentials", "scope", EventIngest.SCOPE), "Authorization", basic);
        assertThat(r.status()).isEqualTo(400);
        assertThat(r.json().get("error").asString()).isEqualTo("access_denied");
        assertThat(workloads.events(w.workload().id(), 1).getFirst().reason()).contains("blocked");
    }

    @Test
    void workloadsProbingForScopesAreFlagged() {
        App app = app("NORMAL", "viewer");
        var read = workloads.createScope(app.id(), "orders.read", "Read orders", "LOW", null, TEST);
        var refund = workloads.createScope(app.id(), "orders.refund", "Refund orders", "HIGH", null, TEST);
        var w = forwarder(false);
        workloads.grant(w.workload().id(), read.id(), "Reads orders", null, TEST);
        String basic = "Basic " + Base64.getEncoder().encodeToString((w.workload().clientId() + ":" + w.clientSecret()).getBytes());
        for (int i = 0; i < 5; i++) {
            browser().postForm("/oauth2/token", Map.of("grant_type", "client_credentials", "scope", refund.name()), "Authorization", basic);
        }
        detections.scan();
        Incidents.Incident inc = incidentAbout(w.workload().id().toString());
        assertThat(inc.subjectType()).isEqualTo("WORKLOAD");
        assertThat(incidents.detail(inc.id()).availableActions()).contains("SUSPEND_WORKLOAD");
    }
}
