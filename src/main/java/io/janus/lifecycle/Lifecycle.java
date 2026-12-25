package io.janus.lifecycle;

import io.janus.catalog.Grants;
import io.janus.common.ApiException;
import io.janus.common.Audit;
import io.janus.common.Audit.Actor;
import io.janus.common.JanusProperties;
import io.janus.identity.Directory;
import io.janus.identity.Directory.Attributes;
import io.janus.identity.Identity;
import io.janus.mail.Emails;
import io.janus.mail.Mailer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.LocalDate;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Joiner, mover, leaver. Whatever the source (HR file, SCIM from Entra ID, an admin in the console),
 * a change to a person goes through here so the access that follows is the same.
 */
@Service
public class Lifecycle {

    private static final Logger log = LoggerFactory.getLogger(Lifecycle.class);
    /** Attributes that decide birthright access; changing one makes someone a mover. */
    static final Set<String> ACCESS_ATTRIBUTES = Set.of("department", "title", "location", "employeeType", "managerId");

    /** emailed: the activation link was also sent to the person (email is configured). */
    public record Joined(Identity identity, String activationLink, boolean emailed) {}

    public record Left(int grantsRevoked, int requestsCancelled, int approvalsReassigned, int directReports) {}

    private final Directory directory;
    private final BirthrightRules rules;
    private final Grants grants;
    private final JdbcClient db;
    private final Audit audit;
    private final JanusProperties props;
    private final Clock clock;
    private final Mailer mailer;
    private final Emails emails;

    private final io.janus.workload.Workloads workloads;

    public Lifecycle(Directory directory, BirthrightRules rules, Grants grants, JdbcClient db, Audit audit,
                     JanusProperties props, Clock clock, Mailer mailer, Emails emails, io.janus.workload.Workloads workloads) {
        this.workloads = workloads;
        this.mailer = mailer;
        this.emails = emails;
        this.directory = directory;
        this.rules = rules;
        this.grants = grants;
        this.db = db;
        this.audit = audit;
        this.props = props;
        this.clock = clock;
    }

    /** A new person. ACTIVE now, or STAGED until their start date. Gets birthright access and an activation link. */
    @Transactional
    public Joined join(Attributes attrs, String source, Actor actor) {
        LocalDate today = LocalDate.now(clock);
        String status = attrs.startDate() != null && attrs.startDate().isAfter(today) ? "STAGED" : "ACTIVE";
        Identity identity = directory.create(attrs, status, source, actor);
        rules.reconcile(identity.id(), actor);
        String token = directory.issueToken(identity.id(), "ACTIVATION", Directory.ACTIVATION_TTL);
        audit.record(actor, "lifecycle.joiner", "identity", identity.id(), identity.username(), Map.of("status", status, "source", source));
        boolean service = "SERVICE".equals(identity.employeeType());
        if (!service) mailer.send(emails.activation(identity.username(), identity.givenName() != null ? identity.givenName() : identity.displayName(), activationLink(token)));
        return new Joined(directory.get(identity.id()), activationLink(token), mailer.enabled() && !service);
    }

    /** Updates attributes; if any that decide access changed, re-applies birthright rules. Returns what changed. */
    @Transactional
    public Map<String, Object[]> update(UUID id, Attributes attrs, Actor actor) {
        Map<String, Object[]> changed = directory.update(id, attrs, actor);
        if (changed.keySet().stream().anyMatch(ACCESS_ATTRIBUTES::contains)) {
            Identity identity = directory.get(id);
            BirthrightRules.Outcome o = rules.reconcile(id, actor);
            Map<String, Object> details = new LinkedHashMap<>();
            changed.forEach((k, v) -> details.put(k, String.valueOf(v[0]) + " -> " + v[1]));
            details.put("granted", o.granted());
            details.put("revoked", o.revoked());
            audit.record(actor, "lifecycle.mover", "identity", id, identity.username(), details);
        }
        if (!changed.isEmpty()) grants.queueProvisioningForAllApps(id);
        return changed;
    }

    /**
     * Someone leaves: they can't sign in, every session and token ends, all access is revoked and
     * deprovisioned, their open requests are cancelled, and approvals waiting on them move to their manager.
     */
    @Transactional
    public Left leave(UUID id, String reason, Actor actor) {
        Identity identity = directory.get(id);
        if ("TERMINATED".equals(identity.status())) return new Left(0, 0, 0, 0);
        if ("ADMIN".equals(identity.consoleRole()) && directory.adminCount() <= 1 && identity.active()) {
            throw ApiException.conflict("LAST_ADMIN", "Make someone else an administrator before this person leaves");
        }
        directory.setStatus(id, "TERMINATED", actor, reason);
        db.sql("UPDATE identities SET end_date = coalesce(end_date, ?), console_role = 'USER' WHERE id = ?")
                .params(LocalDate.now(clock), id).update();
        int revoked = grants.revokeAll(id, "Left the organisation", actor);
        db.sql("DELETE FROM group_members WHERE identity_id = ?").param(id).update();
        db.sql("""
                INSERT INTO provisioning_jobs (app_id, identity_id, operation)
                SELECT app_id, identity_id, 'DEACTIVATE' FROM app_accounts a JOIN applications ap ON ap.id = a.app_id
                 WHERE a.identity_id = ? AND ap.provisioning
                """).param(id).update();
        int cancelled = db.sql("""
                UPDATE access_requests SET status = 'CANCELLED', decided_at = now()
                 WHERE status = 'PENDING' AND (beneficiary_id = ? OR requester_id = ?)
                """).params(id, id).update();
        int reassigned = db.sql("""
                UPDATE request_approvals ra SET approver_id = coalesce(?::uuid, (SELECT a.owner_id FROM access_requests r
                       JOIN entitlements e ON e.id = r.entitlement_id JOIN applications a ON a.id = e.app_id WHERE r.id = ra.request_id))
                 WHERE ra.approver_id = ? AND ra.decision IS NULL
                   AND coalesce(?::uuid, (SELECT a.owner_id FROM access_requests r JOIN entitlements e ON e.id = r.entitlement_id
                       JOIN applications a ON a.id = e.app_id WHERE r.id = ra.request_id)) IS NOT NULL
                """).params(identity.managerId(), id, identity.managerId()).update();
        db.sql("""
                UPDATE review_items SET reviewer_id = ?::uuid WHERE reviewer_id = ? AND decision IS NULL AND ?::uuid IS NOT NULL
                """).params(identity.managerId(), id, identity.managerId()).update();
        int reports = directory.directReports(id).size();
        // Service accounts and agents they owned move to their backup owner or manager, or are suspended.
        int workloadsMoved = workloads.ownerLeft(id, identity.managerId(), actor);
        audit.record(actor, "lifecycle.leaver", "identity", id, identity.username(),
                Map.of("reason", reason == null ? "" : reason, "grantsRevoked", revoked, "requestsCancelled", cancelled,
                        "approvalsReassigned", reassigned, "directReportsWithoutManager", reports, "workloadsOwned", workloadsMoved));
        return new Left(revoked, cancelled, reassigned, reports);
    }

    @Transactional
    public void suspend(UUID id, String reason, Actor actor) {
        Identity i = directory.get(id);
        if (!i.active()) throw ApiException.conflict("NOT_ACTIVE", "Only active identities can be suspended");
        directory.setStatus(id, "SUSPENDED", actor, reason);
        grants.queueProvisioningForAllApps(id);
    }

    @Transactional
    public void resume(UUID id, Actor actor) {
        Identity i = directory.get(id);
        if (!"SUSPENDED".equals(i.status())) throw ApiException.conflict("NOT_SUSPENDED", "This identity isn't suspended");
        directory.setStatus(id, "ACTIVE", actor, "Resumed");
        rules.reconcile(id, actor);
        grants.queueProvisioningForAllApps(id);
    }

    public String newActivationLink(UUID id, Actor actor) {
        Identity i = directory.get(id);
        if ("TERMINATED".equals(i.status())) throw ApiException.conflict("TERMINATED", "This person has left");
        String token = directory.issueToken(id, "ACTIVATION", Directory.ACTIVATION_TTL);
        audit.record(actor, "identity.activation_link_issued", "identity", id, i.username());
        mailer.send(emails.activation(i.username(), i.givenName() != null ? i.givenName() : i.displayName(), activationLink(token)));
        return activationLink(token);
    }

    String activationLink(String token) {
        return props.issuer().replaceAll("/+$", "") + "/activate?token=" + token;
    }

    /** Start and end dates: activates staged joiners on their first day; offboards people past their last day. */
    @Scheduled(fixedDelayString = "PT15M", initialDelayString = "PT1M")
    public void applyDates() {
        LocalDate today = LocalDate.now(clock);
        for (UUID id : db.sql("SELECT id FROM identities WHERE status = 'STAGED' AND (start_date IS NULL OR start_date <= ?)")
                .param(today).query(UUID.class).list()) {
            try {
                directory.setStatus(id, "ACTIVE", Actor.of("lifecycle"), "Start date reached");
                rules.reconcile(id, Actor.of("lifecycle"));
            } catch (RuntimeException e) {
                log.warn("Could not activate {}: {}", id, e.getMessage());
            }
        }
        for (UUID id : db.sql("SELECT id FROM identities WHERE status IN ('ACTIVE', 'SUSPENDED') AND end_date < ?")
                .param(today).query(UUID.class).list()) {
            try {
                leave(id, "End date passed", Actor.of("lifecycle"));
            } catch (RuntimeException e) {
                log.warn("Could not offboard {}: {}", id, e.getMessage());
            }
        }
    }

    public List<Identity> withoutManager() {
        return db.sql("""
                SELECT %s FROM identities i WHERE i.status = 'ACTIVE' AND i.employee_type <> 'SERVICE'
                   AND (i.manager_id IS NULL OR EXISTS (SELECT 1 FROM identities m WHERE m.id = i.manager_id AND m.status = 'TERMINATED'))
                   AND i.console_role <> 'ADMIN'
                """.formatted(Identity.COLUMNS.replace("id, username", "i.id, i.username"))).query(Identity::map).list();
    }
}
