package io.janus.threat;

import io.janus.auth.CurrentUser;
import io.janus.common.Net;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Security operations: administrators act, auditors read (the security chain enforces it for /api/admin). */
@RestController
public class ThreatController {

    private final Incidents incidents;
    private final Detections detections;
    private final Siem siem;
    private final Signals signals;
    private final EventIngest ingest;
    private final CurrentUser me;
    private final JdbcClient db;

    public ThreatController(Incidents incidents, Detections detections, Siem siem, Signals signals, EventIngest ingest, CurrentUser me, JdbcClient db) {
        this.incidents = incidents;
        this.detections = detections;
        this.siem = siem;
        this.signals = signals;
        this.ingest = ingest;
        this.me = me;
        this.db = db;
    }

    public record Overview(Incidents.Overview stats, List<Incidents.Incident> open, List<Incidents.RiskyIdentity> riskyIdentities,
                           List<Incidents.Alert> recentAlerts, List<Siem.Destination> destinations, List<Signals.Receiver> receivers,
                           List<EventIngest.Source> sources) {}

    @GetMapping("/api/admin/security/overview")
    public Overview overview() {
        return new Overview(incidents.overview(), incidents.list("OPEN", null, null, 8), incidents.riskyIdentities(),
                incidents.alerts(null, 24, 8), siem.destinations(), signals.receivers(), ingest.sources());
    }

    // ------------------------------------------------------------------ incidents
    @GetMapping("/api/admin/security/incidents")
    public List<Incidents.Incident> list(@RequestParam(required = false) String status, @RequestParam(required = false) String severity,
                                         @RequestParam(required = false) String q) {
        return incidents.list(status == null ? "OPEN" : status, severity, q, 300);
    }

    @GetMapping("/api/admin/security/incidents/{id}")
    public Incidents.Detail get(@PathVariable UUID id) {
        return incidents.detail(id);
    }

    public record ActionBody(String action, String ip) {}

    @PostMapping("/api/admin/security/incidents/{id}/actions")
    public Incidents.Detail act(@PathVariable UUID id, @RequestBody ActionBody b, HttpServletRequest req) {
        return incidents.act(id, b.action(), b.ip(), Net.clientIp(req), me.actor());
    }

    public record StatusBody(String status, String resolution, String note) {}

    @PostMapping("/api/admin/security/incidents/{id}/status")
    public Incidents.Detail status(@PathVariable UUID id, @RequestBody StatusBody b) {
        return incidents.setStatus(id, b.status(), b.resolution(), b.note(), me.actor());
    }

    public record AssignBody(UUID assigneeId) {}

    @PostMapping("/api/admin/security/incidents/{id}/assign")
    public Incidents.Detail assign(@PathVariable UUID id, @RequestBody AssignBody b) {
        return incidents.assign(id, b.assigneeId() == null ? me.id() : b.assigneeId(), me.actor());
    }

    public record NoteBody(String text) {}

    @PostMapping("/api/admin/security/incidents/{id}/notes")
    public Incidents.Detail note(@PathVariable UUID id, @RequestBody NoteBody b) {
        return incidents.note(id, b.text(), me.actor());
    }

    @GetMapping("/api/admin/security/alerts")
    public List<Incidents.Alert> alerts(@RequestParam(defaultValue = "168") int hours) {
        return incidents.alerts(null, Math.min(Math.max(hours, 1), 24 * 90), 500);
    }

    public record Analyst(UUID id, String displayName, String consoleRole) {}

    @GetMapping("/api/admin/security/analysts")
    public List<Analyst> analysts() {
        return db.sql("SELECT id, display_name, console_role FROM identities WHERE console_role IN ('ADMIN', 'AUDITOR') AND status = 'ACTIVE' ORDER BY display_name")
                .query((rs, i) -> new Analyst(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3))).list();
    }

    // ------------------------------------------------------------------ detections
    public record Rules(List<Detections.Rule> rules, Map<String, String> units) {}

    @GetMapping("/api/admin/security/detections")
    public Rules rules() {
        return new Rules(detections.rules(), Detections.THRESHOLD_UNITS);
    }

    public record RuleBody(boolean enabled, String severity, int threshold, int windowMinutes, List<String> autoResponse) {}

    @PutMapping("/api/admin/security/detections/{key}")
    public Detections.Rule updateRule(@PathVariable String key, @RequestBody RuleBody b) {
        return detections.update(key, b.enabled(), b.severity(), b.threshold(), b.windowMinutes(), b.autoResponse(), me.actor());
    }

    @PostMapping("/api/admin/security/detections/scan")
    public Detections.ScanResult scan() {
        return detections.scan();
    }

    @GetMapping("/api/admin/security/blocked")
    public List<Incidents.Blocked> blocked() {
        return incidents.blocked();
    }

    @DeleteMapping("/api/admin/security/blocked/{ip}")
    public void unblock(@PathVariable String ip) {
        incidents.unblock(ip, me.actor());
    }

    // ------------------------------------------------------------------ integrations
    public record Integrations(List<Siem.Destination> destinations, List<Signals.Receiver> receivers, List<Signals.Sent> signalLog,
                               List<EventIngest.Source> sources, String ingestUrl, String ingestScope) {}

    @GetMapping("/api/admin/security/integrations")
    public Integrations integrations() {
        return new Integrations(siem.destinations(), signals.receivers(), signals.recent(30), ingest.sources(), "/signals/v1/events", EventIngest.SCOPE);
    }

    public record DestinationBody(String name, String kind, String url, String secret, String splunkIndex, Boolean enabled) {}

    @PostMapping("/api/admin/security/siem")
    public Siem.Destination createDestination(@RequestBody DestinationBody b) {
        return siem.save(null, b.name(), b.kind(), b.url(), b.secret(), b.splunkIndex(), b.enabled() == null || b.enabled(), me.actor());
    }

    @PutMapping("/api/admin/security/siem/{id}")
    public Siem.Destination updateDestination(@PathVariable UUID id, @RequestBody DestinationBody b) {
        return siem.save(id, b.name(), b.kind(), b.url(), b.secret(), b.splunkIndex(), b.enabled() == null || b.enabled(), me.actor());
    }

    @DeleteMapping("/api/admin/security/siem/{id}")
    public void deleteDestination(@PathVariable UUID id) {
        siem.delete(id, me.actor());
    }

    @PostMapping("/api/admin/security/siem/{id}/test")
    public Map<String, Object> testDestination(@PathVariable UUID id) {
        return siem.test(id, me.actor());
    }

    public record ReceiverBody(String name, UUID appId, String endpoint, String audience, Boolean enabled) {}

    @PostMapping("/api/admin/security/receivers")
    public Signals.Receiver createReceiver(@RequestBody ReceiverBody b) {
        return signals.saveReceiver(null, b.name(), b.appId(), b.endpoint(), b.audience(), b.enabled() == null || b.enabled(), me.actor());
    }

    @PutMapping("/api/admin/security/receivers/{id}")
    public Signals.Receiver updateReceiver(@PathVariable UUID id, @RequestBody ReceiverBody b) {
        return signals.saveReceiver(id, b.name(), b.appId(), b.endpoint(), b.audience(), b.enabled() == null || b.enabled(), me.actor());
    }

    @DeleteMapping("/api/admin/security/receivers/{id}")
    public void deleteReceiver(@PathVariable UUID id) {
        signals.deleteReceiver(id, me.actor());
    }

    @PostMapping("/api/admin/security/receivers/{id}/test")
    public Map<String, Object> testReceiver(@PathVariable UUID id) {
        int status;
        try {
            status = signals.test(id, me.actor());
        } catch (RuntimeException e) {
            return Map.of("ok", false, "status", 0, "response", String.valueOf(e.getMessage()));
        }
        return Map.of("ok", status / 100 == 2, "status", status, "response", status / 100 == 2 ? "Accepted" : "Refused");
    }
}
