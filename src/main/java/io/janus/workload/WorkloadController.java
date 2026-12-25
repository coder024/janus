package io.janus.workload;

import io.janus.auth.CurrentUser;
import io.janus.common.ApiException;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Non-human identities. Under /api/admin: administrators change, auditors read (enforced by the security
 * chain). Under /api/me/workloads: owners see theirs, confirm they're still needed, and can stop them.
 */
@RestController
public class WorkloadController {

    private final Workloads workloads;
    private final Compliance compliance;
    private final CurrentUser me;

    public WorkloadController(Workloads workloads, Compliance compliance, CurrentUser me) {
        this.workloads = workloads;
        this.compliance = compliance;
        this.me = me;
    }

    public record Summary(List<Workloads.Workload> workloads, Map<String, Long> counts, int findings) {}

    @GetMapping("/api/admin/workloads")
    public Summary list(@RequestParam(required = false) String kind, @RequestParam(required = false) String status) {
        var all = workloads.list(null, null, null);
        Map<String, Long> counts = Map.of(
                "AI_AGENT", all.stream().filter(w -> "AI_AGENT".equals(w.kind()) && !"RETIRED".equals(w.status())).count(),
                "SERVICE", all.stream().filter(w -> "SERVICE".equals(w.kind()) && !"RETIRED".equals(w.status())).count(),
                "INTEGRATION", all.stream().filter(w -> "INTEGRATION".equals(w.kind()) && !"RETIRED".equals(w.status())).count(),
                "SUSPENDED", all.stream().filter(w -> "SUSPENDED".equals(w.status())).count());
        var shown = all.stream().filter(w -> (kind == null || kind.isBlank() || kind.equals(w.kind()))
                && (status == null || status.isBlank() || status.equals(w.status()))).toList();
        return new Summary(shown, counts, workloads.findings().size());
    }

    public record Detail(Workloads.Workload workload, List<Workloads.Grant> grants, List<Workloads.Event> events,
                         List<Workloads.Finding> findings, List<Workloads.Scope> scopes, String tokenEndpoint) {}

    @GetMapping("/api/admin/workloads/{id}")
    public Detail get(@PathVariable UUID id) {
        return detail(id);
    }

    Detail detail(UUID id) {
        var w = workloads.get(id);
        return new Detail(w, workloads.grants(id), workloads.events(id, 20),
                workloads.findings().stream().filter(f -> id.equals(f.workloadId())).toList(), workloads.scopes(null), "/oauth2/token");
    }

    @PostMapping("/api/admin/workloads")
    public Workloads.Created create(@RequestBody Workloads.Input in) {
        return workloads.create(in, me.actor());
    }

    @PutMapping("/api/admin/workloads/{id}")
    public Workloads.Workload update(@PathVariable UUID id, @RequestBody Workloads.Input in) {
        return workloads.update(id, in, me.actor());
    }

    public record GrantBody(UUID scopeId, String justification, Instant expiresAt) {}

    @PostMapping("/api/admin/workloads/{id}/grants")
    public Detail grant(@PathVariable UUID id, @RequestBody GrantBody b) {
        workloads.grant(id, b.scopeId(), b.justification(), b.expiresAt(), me.actor());
        return detail(id);
    }

    @DeleteMapping("/api/admin/workloads/{id}/grants/{scopeId}")
    public Detail revoke(@PathVariable UUID id, @PathVariable UUID scopeId, @RequestParam(required = false) String reason) {
        workloads.revoke(id, scopeId, reason, me.actor());
        return detail(id);
    }

    @PostMapping("/api/admin/workloads/{id}/secret")
    public Map<String, String> rotate(@PathVariable UUID id) {
        return Map.of("clientSecret", workloads.rotateSecret(id, me.actor()));
    }

    public record Reason(String reason) {}

    @PostMapping("/api/admin/workloads/{id}/suspend")
    public Detail suspend(@PathVariable UUID id, @RequestBody Reason b) {
        workloads.suspend(id, b.reason(), me.actor());
        return detail(id);
    }

    @PostMapping("/api/admin/workloads/{id}/resume")
    public Detail resume(@PathVariable UUID id) {
        workloads.resume(id, me.actor());
        return detail(id);
    }

    @PostMapping("/api/admin/workloads/{id}/retire")
    public Detail retire(@PathVariable UUID id, @RequestBody Reason b) {
        workloads.retire(id, b.reason(), me.actor());
        return detail(id);
    }

    @PostMapping("/api/admin/workloads/{id}/attest")
    public Detail attestAsAdmin(@PathVariable UUID id) {
        workloads.attest(id, me.actor(), me.id(), true);
        return detail(id);
    }

    @GetMapping("/api/admin/workload-findings")
    public List<Workloads.Finding> findings() {
        return workloads.findings();
    }

    @GetMapping("/api/admin/workload-events")
    public List<Workloads.Event> events(@RequestParam(defaultValue = "100") int limit) {
        return workloads.events(null, limit);
    }

    // ------------------------------------------------------------------ scopes
    @GetMapping("/api/admin/scopes")
    public List<Workloads.Scope> scopes(@RequestParam(required = false) UUID appId) {
        return workloads.scopes(appId);
    }

    public record ScopeBody(String action, String description, String risk, UUID entitlementId) {}

    @PostMapping("/api/admin/applications/{appId}/scopes")
    public Workloads.Scope createScope(@PathVariable UUID appId, @RequestBody ScopeBody b) {
        return workloads.createScope(appId, b.action(), b.description(), b.risk() == null ? "LOW" : b.risk(), b.entitlementId(), me.actor());
    }

    @DeleteMapping("/api/admin/scopes/{id}")
    public void deleteScope(@PathVariable UUID id) {
        workloads.deleteScope(id, me.actor());
    }

    // ------------------------------------------------------------------ compliance
    @GetMapping("/api/admin/compliance")
    public Compliance.Report compliance() {
        return compliance.report();
    }

    /** Evidence for auditors: every non-human identity, its owner, purpose, scopes and dates. */
    @GetMapping(value = "/api/admin/workloads/export.csv", produces = "text/csv")
    public ResponseEntity<String> export() {
        StringBuilder b = new StringBuilder("name,kind,environment,status,owner,backup_owner,purpose,acts_for_people,host_application,scope,scope_risk,"
                + "justification,granted_by,granted_at,scope_ends,scope_last_used,workload_ends,owner_confirmed,secret_created,last_used\n");
        for (var w : workloads.list(null, null, null)) {
            var grants = workloads.grants(w.id());
            if (grants.isEmpty()) grants = List.of(new Workloads.Grant(null, "", "", "", "", "", "", null, null, null, 0));
            for (var g : grants) {
                b.append(String.join(",", csv(w.name()), w.kind(), w.environment(), w.status(), csv(w.ownerName()), csv(w.backupOwnerName()),
                        csv(w.purpose()), String.valueOf(w.delegation()), csv(w.hostAppName()), csv(g.scope()), csv(g.risk()), csv(g.justification()),
                        csv(g.grantedBy()), s(g.grantedAt()), s(g.expiresAt()), s(g.lastUsedAt()), s(w.expiresAt()), s(w.attestedAt()),
                        s(w.secretCreatedAt()), s(w.lastUsedAt()))).append('\n');
            }
        }
        return ResponseEntity.ok().header("Content-Disposition", "attachment; filename=\"janus-non-human-identities.csv\"")
                .contentType(MediaType.parseMediaType("text/csv")).body(b.toString());
    }

    static String s(Instant i) {
        return i == null ? "" : i.toString();
    }

    static String csv(String v) {
        if (v == null) return "";
        String x = v.replace("\"", "\"\"");
        // Neutralise spreadsheet formulas in exported text.
        if (!x.isEmpty() && "=+-@".indexOf(x.charAt(0)) >= 0) x = "'" + x;
        return "\"" + x + "\"";
    }

    // ------------------------------------------------------------------ owners (My Access)
    @GetMapping("/api/me/workloads")
    public List<Workloads.Workload> mine() {
        return workloads.list(null, null, me.id()).stream().filter(w -> !"RETIRED".equals(w.status())).toList();
    }

    @PostMapping("/api/me/workloads/{id}/attest")
    public Workloads.Workload attest(@PathVariable UUID id) {
        return workloads.attest(id, me.actor(), me.id(), false);
    }

    /** Owners can always stop their own workload (but only administrators start it again). */
    @PostMapping("/api/me/workloads/{id}/suspend")
    public Workloads.Workload suspendMine(@PathVariable UUID id, @RequestBody Reason b) {
        var w = workloads.get(id);
        if (!me.id().equals(w.ownerId()) && !me.id().equals(w.backupOwnerId())) throw ApiException.forbidden("NOT_OWNER", "Only its owners can stop it here");
        return workloads.suspend(id, b.reason(), me.actor());
    }
}
