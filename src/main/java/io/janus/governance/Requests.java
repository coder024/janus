package io.janus.governance;

import io.janus.catalog.Catalog;
import io.janus.catalog.Catalog.Entitlement;
import io.janus.catalog.Grants;
import io.janus.catalog.Grants.GrantOptions;
import io.janus.common.ApiException;
import io.janus.common.Audit;
import io.janus.common.Audit.Actor;
import io.janus.identity.Directory;
import io.janus.identity.Identity;
import io.janus.mail.Emails;
import io.janus.mail.Mailer;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Access requests. Someone asks for an entitlement (for themselves, or a manager for a direct report),
 * with a reason. Approvals follow the entitlement's policy: none, the manager, or the manager then the
 * application owner. Nobody approves their own access. Separation-of-duties conflicts are refused up front
 * (BLOCK) or shown to approvers (WARN). Time-limited access is revoked automatically when it expires.
 */
@Service
public class Requests {

    public record Approval(int step, String kind, UUID approverId, String approverName, String decision, String comment, Instant decidedAt) {}

    public record Request(UUID id, UUID requesterId, String requesterName, UUID beneficiaryId, String beneficiaryName,
                          String beneficiaryUsername, UUID entitlementId, String entitlementName, String appName, String risk,
                          String justification, Integer durationDays, String status, String sodWarning, Instant createdAt,
                          Instant decidedAt, List<Approval> approvals) {}

    private final JdbcClient db;
    private final Catalog catalog;
    private final Grants grants;
    private final Directory directory;
    private final Audit audit;
    private final Mailer mailer;
    private final Emails emails;

    public Requests(JdbcClient db, Catalog catalog, Grants grants, Directory directory, Audit audit, Mailer mailer, Emails emails) {
        this.mailer = mailer;
        this.emails = emails;
        this.db = db;
        this.catalog = catalog;
        this.grants = grants;
        this.directory = directory;
        this.audit = audit;
    }

    @Transactional
    public Request create(UUID requesterId, UUID beneficiaryId, UUID entitlementId, String justification, Integer durationDays) {
        Identity requester = directory.get(requesterId);
        Identity beneficiary = directory.get(beneficiaryId);
        Entitlement ent = catalog.entitlement(entitlementId);
        if (!requesterId.equals(beneficiaryId) && !requesterId.equals(beneficiary.managerId())) {
            throw ApiException.forbidden("NOT_YOUR_REPORT", "You can request access for yourself or your direct reports");
        }
        if (!beneficiary.active()) throw ApiException.conflict("NOT_ACTIVE", beneficiary.displayName() + " isn't active");
        if (!ent.requestable()) throw ApiException.forbidden("NOT_REQUESTABLE", ent.name() + " can't be requested. Ask the application owner.");
        if (justification == null || justification.strip().length() < 10) {
            throw ApiException.badRequest("JUSTIFICATION_REQUIRED", "Say why this access is needed (at least 10 characters)");
        }
        if (grants.active(beneficiaryId, entitlementId).isPresent()) throw ApiException.conflict("ALREADY_HAS", beneficiary.displayName() + " already has " + ent.name());
        Integer days = durationDays;
        if (ent.maxDays() != null && (days == null || days > ent.maxDays())) days = ent.maxDays();
        if (days != null && (days < 1 || days > 365)) throw ApiException.badRequest("INVALID_DURATION", "Duration must be 1 to 365 days");

        String warning = null;
        for (Grants.Conflict c : grants.conflicts(beneficiaryId, entitlementId)) {
            if ("BLOCK".equals(c.enforcement())) {
                throw ApiException.conflict("SOD_CONFLICT", "Not allowed by \"" + c.policyName() + "\": " + beneficiary.displayName()
                        + " already has " + c.heldEntitlementName() + ". Remove that first.");
            }
            warning = "Conflicts with \"" + c.policyName() + "\" (already has " + c.heldEntitlementName() + ")";
        }

        List<Object[]> steps = new ArrayList<>();
        UUID owner = catalog.app(ent.appId()).ownerId();
        UUID manager = beneficiary.managerId();
        if (!"NONE".equals(ent.approval())) {
            UUID first = manager != null && !manager.equals(beneficiaryId) ? manager : owner;
            if (first == null || first.equals(beneficiaryId)) {
                throw ApiException.unprocessable("NO_APPROVER", "There is nobody to approve this: " + beneficiary.displayName()
                        + " has no manager and " + ent.appName() + " has no other owner");
            }
            steps.add(new Object[]{first.equals(manager) ? "MANAGER" : "APP_OWNER", first});
            if ("MANAGER_AND_OWNER".equals(ent.approval()) && owner != null && !owner.equals(first) && !owner.equals(beneficiaryId)) {
                steps.add(new Object[]{"APP_OWNER", owner});
            }
        }
        UUID id = UUID.randomUUID();
        try {
            db.sql("""
                    INSERT INTO access_requests (id, requester_id, beneficiary_id, entitlement_id, justification, duration_days, sod_warning)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """).params(id, requesterId, beneficiaryId, entitlementId, justification.strip(), days, warning).update();
        } catch (org.springframework.dao.DuplicateKeyException e) {
            throw ApiException.conflict("ALREADY_REQUESTED", "There's already a pending request for this");
        }
        for (int s = 0; s < steps.size(); s++) {
            db.sql("INSERT INTO request_approvals (request_id, step, kind, approver_id) VALUES (?, ?, ?, ?)")
                    .params(id, s + 1, steps.get(s)[0], steps.get(s)[1]).update();
        }
        Actor actor = new Actor(requesterId, requester.username());
        audit.record(actor, "request.created", "request", id, ent.appName() + " / " + ent.name(),
                Map.of("for", beneficiary.username(), "justification", justification.strip(), "durationDays", days == null ? "permanent" : days));
        if (steps.isEmpty()) fulfil(id, actor);
        else notifyApprover(get(id));
        return get(id);
    }

    /** Records one approver's decision. The last approval grants the access; any denial ends the request. */
    @Transactional
    public Request decide(UUID requestId, UUID approverId, boolean approve, String comment) {
        Request r = get(requestId);
        if (!"PENDING".equals(r.status())) throw ApiException.conflict("NOT_PENDING", "This request was already " + r.status().toLowerCase());
        Approval current = r.approvals().stream().filter(a -> a.decision() == null).findFirst()
                .orElseThrow(() -> ApiException.conflict("NOT_PENDING", "Nothing left to decide"));
        if (!current.approverId().equals(approverId)) throw ApiException.forbidden("NOT_APPROVER", "This request is waiting for " + current.approverName());
        if (approverId.equals(r.beneficiaryId())) throw ApiException.forbidden("SELF_APPROVAL", "You can't approve your own access");
        if (!approve && (comment == null || comment.isBlank())) throw ApiException.badRequest("COMMENT_REQUIRED", "Say why you're denying it");
        Identity approver = directory.get(approverId);
        Actor actor = new Actor(approverId, approver.username());
        db.sql("UPDATE request_approvals SET decision = ?, comment = ?, decided_at = now() WHERE request_id = ? AND step = ?")
                .params(approve ? "APPROVED" : "DENIED", comment, requestId, current.step()).update();
        audit.record(actor, approve ? "request.approved" : "request.denied", "request", requestId,
                r.appName() + " / " + r.entitlementName(), Map.of("step", current.step(), "comment", comment == null ? "" : comment));
        if (!approve) {
            db.sql("UPDATE access_requests SET status = 'DENIED', decided_at = now() WHERE id = ?").param(requestId).update();
            notifyDecision(get(requestId), false, comment);
        } else if (r.approvals().stream().filter(a -> a.decision() == null).count() == 1) {
            fulfil(requestId, actor);
            Request done = get(requestId);
            if ("APPROVED".equals(done.status())) notifyDecision(done, true, comment);
        } else {
            notifyApprover(get(requestId));
        }
        return get(requestId);
    }

    private void notifyApprover(Request r) {
        r.approvals().stream().filter(a -> a.decision() == null).findFirst().flatMap(a -> directory.find(a.approverId())).ifPresent(a ->
                mailer.send(emails.approvalWaiting(a.username(), firstName(a), r.beneficiaryName(), r.entitlementName() + " in " + r.appName(), r.justification())));
    }

    private void notifyDecision(Request r, boolean approved, String comment) {
        directory.find(r.beneficiaryId()).ifPresent(b ->
                mailer.send(emails.requestDecided(b.username(), firstName(b), r.entitlementName() + " in " + r.appName(), approved, comment)));
        if (!r.requesterId().equals(r.beneficiaryId())) {
            directory.find(r.requesterId()).ifPresent(q ->
                    mailer.send(emails.requestDecided(q.username(), firstName(q), r.entitlementName() + " in " + r.appName() + " for " + r.beneficiaryName(), approved, comment)));
        }
    }

    static String firstName(Identity i) {
        return i.givenName() != null ? i.givenName() : i.displayName();
    }

    @Transactional
    public Request cancel(UUID requestId, UUID by) {
        Request r = get(requestId);
        if (!r.requesterId().equals(by) && !r.beneficiaryId().equals(by)) throw ApiException.forbidden("NOT_YOURS", "Only the requester can cancel");
        if (!"PENDING".equals(r.status())) throw ApiException.conflict("NOT_PENDING", "This request is already " + r.status().toLowerCase());
        db.sql("UPDATE access_requests SET status = 'CANCELLED', decided_at = now() WHERE id = ?").param(requestId).update();
        audit.record(new Actor(by, directory.get(by).username()), "request.cancelled", "request", requestId, r.entitlementName());
        return get(requestId);
    }

    private void fulfil(UUID requestId, Actor actor) {
        Request r = get(requestId);
        Instant expires = r.durationDays() == null ? null : Instant.now().plus(Duration.ofDays(r.durationDays()));
        try {
            grants.grant(r.beneficiaryId(), r.entitlementId(), new GrantOptions("REQUEST", null, requestId, expires, false), actor);
            db.sql("UPDATE access_requests SET status = 'APPROVED', decided_at = now() WHERE id = ?").param(requestId).update();
        } catch (ApiException e) {
            db.sql("UPDATE access_requests SET status = 'FAILED', decided_at = now(), sod_warning = ? WHERE id = ?")
                    .params(e.getMessage(), requestId).update();
            audit.record(actor, "request.failed", "request", requestId, r.entitlementName(), Map.of("reason", e.getMessage()));
        }
    }

    /** Revokes requested access that has reached its end date. */
    @Scheduled(fixedDelayString = "PT1M", initialDelayString = "PT30S")
    public void expire() {
        for (UUID g : db.sql("SELECT id FROM access_grants WHERE revoked_at IS NULL AND expires_at < now()").query(UUID.class).list()) {
            grants.revoke(g, "Access period ended", Actor.of("expiry"));
        }
    }

    // ------------------------------------------------------------------ queries
    private static final String SELECT = """
            SELECT r.id, r.requester_id, rq.display_name, r.beneficiary_id, b.display_name, b.username, r.entitlement_id, e.name,
                   a.name, e.risk, r.justification, r.duration_days, r.status, r.sod_warning, r.created_at, r.decided_at
              FROM access_requests r
              JOIN identities rq ON rq.id = r.requester_id
              JOIN identities b ON b.id = r.beneficiary_id
              JOIN entitlements e ON e.id = r.entitlement_id
              JOIN applications a ON a.id = e.app_id
            """;

    private List<Request> query(String where, Object... args) {
        List<Request> base = db.sql(SELECT + where).params(List.of(args)).query((rs, i) -> {
            int days = rs.getInt(12);
            boolean noDays = rs.wasNull();
            return new Request(rs.getObject(1, UUID.class), rs.getObject(2, UUID.class), rs.getString(3), rs.getObject(4, UUID.class),
                    rs.getString(5), rs.getString(6), rs.getObject(7, UUID.class), rs.getString(8), rs.getString(9), rs.getString(10),
                    rs.getString(11), noDays ? null : days, rs.getString(13), rs.getString(14), rs.getTimestamp(15).toInstant(),
                    rs.getTimestamp(16) == null ? null : rs.getTimestamp(16).toInstant(), List.of());
        }).list();
        if (base.isEmpty()) return base;
        List<UUID> ids = base.stream().map(Request::id).toList();
        Map<UUID, List<Approval>> approvals = new java.util.HashMap<>();
        db.sql("""
                SELECT ra.request_id, ra.step, ra.kind, ra.approver_id, i.display_name, ra.decision, ra.comment, ra.decided_at
                  FROM request_approvals ra JOIN identities i ON i.id = ra.approver_id
                 WHERE ra.request_id = ANY(?) ORDER BY ra.step
                """).param(ids.toArray(new UUID[0])).query((rs, i) -> {
            approvals.computeIfAbsent(rs.getObject(1, UUID.class), k -> new ArrayList<>()).add(new Approval(rs.getInt(2), rs.getString(3),
                    rs.getObject(4, UUID.class), rs.getString(5), rs.getString(6), rs.getString(7),
                    rs.getTimestamp(8) == null ? null : rs.getTimestamp(8).toInstant()));
            return null;
        }).list();
        return base.stream().map(r -> new Request(r.id(), r.requesterId(), r.requesterName(), r.beneficiaryId(), r.beneficiaryName(),
                r.beneficiaryUsername(), r.entitlementId(), r.entitlementName(), r.appName(), r.risk(), r.justification(), r.durationDays(),
                r.status(), r.sodWarning(), r.createdAt(), r.decidedAt(), approvals.getOrDefault(r.id(), List.of()))).toList();
    }

    public Request get(UUID id) {
        return query(" WHERE r.id = ?", id).stream().findFirst().orElseThrow(() -> ApiException.notFound("Request"));
    }

    public List<Request> mine(UUID identityId) {
        return query(" WHERE r.requester_id = ? OR r.beneficiary_id = ? ORDER BY r.created_at DESC LIMIT 100", identityId, identityId);
    }

    /** Requests whose current step waits on this approver. */
    public List<Request> waitingOn(UUID approverId) {
        return query("""
                 WHERE r.status = 'PENDING' AND EXISTS (
                       SELECT 1 FROM request_approvals ra WHERE ra.request_id = r.id AND ra.approver_id = ? AND ra.decision IS NULL
                          AND ra.step = (SELECT min(step) FROM request_approvals x WHERE x.request_id = r.id AND x.decision IS NULL))
                 ORDER BY r.created_at
                """, approverId);
    }

    public List<Request> all(String status) {
        if (status == null || status.isBlank()) return query(" ORDER BY r.created_at DESC LIMIT 200");
        return query(" WHERE r.status = ? ORDER BY r.created_at DESC LIMIT 200", status);
    }
}
