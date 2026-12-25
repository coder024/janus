package io.janus.governance;

import io.janus.catalog.Grants;
import io.janus.common.ApiException;
import io.janus.common.Audit;
import io.janus.common.Audit.Actor;
import io.janus.identity.Directory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.sql.Array;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Access certifications (access reviews). A campaign asks managers or application owners to confirm,
 * item by item, that each person still needs their access. Each item carries a recommendation with its
 * reasons, worked out from facts Janus has (usage, status, conflicts, how it was granted); the
 * reviewer decides. Revoke takes effect immediately. When the campaign closes, undecided items are
 * revoked if the campaign says so - unreviewed access isn't kept by default.
 */
@Service
public class Certifications {

    public static final Duration UNUSED = Duration.ofDays(90);

    public record Campaign(UUID id, String name, String reviewer, UUID appId, String appName, String status, Instant dueAt,
                           boolean revokeOnClose, Instant createdAt, Instant completedAt, int items, int decided, int revoked) {}

    public record Item(UUID id, UUID campaignId, String campaignName, UUID grantId, UUID identityId, String identityName,
                       String username, String department, String identityStatus, String appName, String entitlementName, String risk,
                       String source, Instant grantedAt, Instant lastUsedAt, UUID reviewerId, String reviewerName,
                       String recommendation, List<String> reasons, String decision, String comment, Instant decidedAt) {}

    private final JdbcClient db;
    private final Grants grants;
    private final Directory directory;
    private final Audit audit;
    private final io.janus.mail.Mailer mailer;
    private final io.janus.mail.Emails emails;

    public Certifications(JdbcClient db, Grants grants, Directory directory, Audit audit, io.janus.mail.Mailer mailer,
                          io.janus.mail.Emails emails) {
        this.mailer = mailer;
        this.emails = emails;
        this.db = db;
        this.grants = grants;
        this.directory = directory;
        this.audit = audit;
    }

    @Transactional
    public Campaign create(String name, String reviewer, UUID appId, int dueInDays, boolean revokeOnClose, Actor actor) {
        if (name == null || name.isBlank()) throw ApiException.badRequest("NAME_REQUIRED", "A campaign needs a name");
        if (!List.of("MANAGER", "APP_OWNER").contains(reviewer)) throw ApiException.badRequest("INVALID_REVIEWER", "Reviewer must be MANAGER or APP_OWNER");
        if (dueInDays < 1 || dueInDays > 90) throw ApiException.badRequest("INVALID_DUE", "Due in 1 to 90 days");
        UUID id = UUID.randomUUID();
        db.sql("""
                INSERT INTO certification_campaigns (id, name, reviewer, app_id, due_at, revoke_on_close, created_by)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """).params(id, name.strip(), reviewer, appId, java.sql.Timestamp.from(Instant.now().plus(Duration.ofDays(dueInDays))),
                revokeOnClose, actor.id()).update();

        record Candidate(UUID grantId, UUID identityId, String status, UUID managerId, UUID ownerId, String source,
                         Instant grantedAt, Instant lastUsed, LocalDate endDate, UUID entitlementId) {}
        List<Candidate> candidates = db.sql("""
                SELECT g.id, g.identity_id, i.status, i.manager_id, a.owner_id, g.source, g.granted_at, g.last_used_at, i.end_date, g.entitlement_id
                  FROM access_grants g
                  JOIN identities i ON i.id = g.identity_id
                  JOIN entitlements e ON e.id = g.entitlement_id
                  JOIN applications a ON a.id = e.app_id
                 WHERE g.revoked_at IS NULL AND (?::uuid IS NULL OR a.id = ?::uuid)
                """).params(appId, appId).query((rs, i) -> new Candidate(rs.getObject(1, UUID.class), rs.getObject(2, UUID.class), rs.getString(3),
                rs.getObject(4, UUID.class), rs.getObject(5, UUID.class), rs.getString(6), rs.getTimestamp(7).toInstant(),
                rs.getTimestamp(8) == null ? null : rs.getTimestamp(8).toInstant(), rs.getObject(9, LocalDate.class),
                rs.getObject(10, UUID.class))).list();
        int n = 0;
        for (Candidate c : candidates) {
            UUID rev = "MANAGER".equals(reviewer) ? (c.managerId() != null ? c.managerId() : c.ownerId()) : c.ownerId();
            if (rev == null || rev.equals(c.identityId())) {
                // Nobody may certify their own access: fall back to the other reviewer, then the campaign's creator.
                rev = "MANAGER".equals(reviewer) ? c.ownerId() : c.managerId();
                if (rev == null || rev.equals(c.identityId())) rev = actor.id();
                if (rev == null || rev.equals(c.identityId())) continue;
            }
            List<String> reasons = new ArrayList<>();
            String rec = recommend(c.status(), c.source(), c.grantedAt(), c.lastUsed(), c.endDate(),
                    grants.conflicts(c.identityId(), c.entitlementId()).stream().map(Grants.Conflict::policyName).toList(), reasons);
            db.sql("""
                    INSERT INTO review_items (id, campaign_id, grant_id, reviewer_id, recommendation, reasons) VALUES (?, ?, ?, ?, ?, ?)
                    """).params(UUID.randomUUID(), id, c.grantId(), rev, rec, reasons.toArray(new String[0])).update();
            n++;
        }
        audit.record(actor, "campaign.created", "campaign", id, name, Map.of("reviewer", reviewer, "items", n));
        Campaign created = campaign(id);
        String due = java.time.format.DateTimeFormatter.ofPattern("d MMM yyyy").withZone(java.time.ZoneOffset.UTC).format(created.dueAt());
        db.sql("SELECT reviewer_id, count(*)::int FROM review_items WHERE campaign_id = ? GROUP BY reviewer_id").param(id)
                .query((rs, i) -> new Object[]{rs.getObject(1, UUID.class), rs.getInt(2)}).list()
                .forEach(r -> directory.find((UUID) r[0]).ifPresent(p -> mailer.send(emails.reviewAssigned(p.username(),
                        p.givenName() != null ? p.givenName() : p.displayName(), name.strip(), (Integer) r[1], due))));
        return created;
    }

    /** Recommendation and its reasons. REVOKE when anything suggests the access is no longer needed. */
    public static String recommend(String status, String source, Instant grantedAt, Instant lastUsed, LocalDate endDate,
                            List<String> sodConflicts, List<String> reasons) {
        Instant cutoff = Instant.now().minus(UNUSED);
        if (!"ACTIVE".equals(status)) reasons.add("Account is " + status.toLowerCase());
        if (endDate != null && endDate.isBefore(LocalDate.now())) reasons.add("Past their end date (" + endDate + ")");
        for (String p : sodConflicts) reasons.add("Conflicts with \"" + p + "\"");
        if (lastUsed == null && grantedAt.isBefore(cutoff)) reasons.add("Never used in " + UNUSED.toDays() + "+ days");
        else if (lastUsed != null && lastUsed.isBefore(cutoff)) reasons.add("Not used since " + lastUsed.toString().substring(0, 10));
        if (!reasons.isEmpty()) return "REVOKE";
        if ("BIRTHRIGHT".equals(source)) reasons.add("Birthright access for their role");
        if (lastUsed != null) {
            long days = Math.max(0, Duration.between(lastUsed, Instant.now()).toDays());
            reasons.add(days == 0 ? "Used today" : days == 1 ? "Used yesterday" : "Used " + days + " days ago");
        }
        else reasons.add("Granted recently");
        return "KEEP";
    }

    @Transactional
    public Item decide(UUID itemId, UUID reviewerId, String decision, String comment) {
        Item item = item(itemId);
        if (!item.reviewerId().equals(reviewerId)) throw ApiException.forbidden("NOT_REVIEWER", "This item is assigned to " + item.reviewerName());
        if (!"ACTIVE".equals(campaign(item.campaignId()).status())) throw ApiException.conflict("CAMPAIGN_CLOSED", "This campaign is closed");
        if (!List.of("KEEP", "REVOKE").contains(decision)) throw ApiException.badRequest("INVALID_DECISION", "Decide KEEP or REVOKE");
        if ("REVOKE".equals(decision) && (comment == null || comment.isBlank()) && "KEEP".equals(item.recommendation())) {
            throw ApiException.badRequest("COMMENT_REQUIRED", "Add a comment when revoking access that was recommended to keep");
        }
        if ("KEEP".equals(decision) && "REVOKE".equals(item.recommendation()) && (comment == null || comment.isBlank())) {
            throw ApiException.badRequest("COMMENT_REQUIRED", "Add a comment when keeping access that was recommended for removal");
        }
        Actor actor = new Actor(reviewerId, directory.get(reviewerId).username());
        db.sql("UPDATE review_items SET decision = ?, comment = ?, decided_at = now() WHERE id = ?").params(decision, comment, itemId).update();
        if ("REVOKE".equals(decision)) grants.revoke(item.grantId(), "Removed in access review \"" + item.campaignName() + "\"", actor);
        audit.record(actor, "review.decided", "review_item", itemId, item.appName() + " / " + item.entitlementName(),
                Map.of("identity", item.username(), "decision", decision, "recommendation", item.recommendation(),
                        "comment", comment == null ? "" : comment));
        return item(itemId);
    }

    @Transactional
    public Campaign close(UUID campaignId, Actor actor) {
        Campaign c = campaign(campaignId);
        if (!"ACTIVE".equals(c.status())) return c;
        int revoked = 0;
        if (c.revokeOnClose()) {
            for (Item i : items(campaignId, null)) {
                if (i.decision() == null) {
                    db.sql("UPDATE review_items SET decision = 'REVOKE', comment = 'Not reviewed before the campaign closed', decided_at = now() WHERE id = ?")
                            .param(i.id()).update();
                    if (grants.revoke(i.grantId(), "Not reviewed in \"" + c.name() + "\"", actor)) revoked++;
                }
            }
        }
        db.sql("UPDATE certification_campaigns SET status = 'COMPLETED', completed_at = now() WHERE id = ?").param(campaignId).update();
        audit.record(actor, "campaign.closed", "campaign", campaignId, c.name(), Map.of("revokedUnreviewed", revoked));
        return campaign(campaignId);
    }

    @Scheduled(fixedDelayString = "PT15M", initialDelayString = "PT2M")
    public void closeOverdue() {
        for (UUID id : db.sql("SELECT id FROM certification_campaigns WHERE status = 'ACTIVE' AND due_at < now()").query(UUID.class).list()) {
            close(id, Actor.of("campaign-deadline"));
        }
    }

    // ------------------------------------------------------------------ queries
    private static final String CAMPAIGN_SELECT = """
            SELECT c.id, c.name, c.reviewer, c.app_id, a.name, c.status, c.due_at, c.revoke_on_close, c.created_at, c.completed_at,
                   (SELECT count(*) FROM review_items r WHERE r.campaign_id = c.id)::int,
                   (SELECT count(*) FROM review_items r WHERE r.campaign_id = c.id AND r.decision IS NOT NULL)::int,
                   (SELECT count(*) FROM review_items r WHERE r.campaign_id = c.id AND r.decision = 'REVOKE')::int
              FROM certification_campaigns c LEFT JOIN applications a ON a.id = c.app_id
            """;

    private Campaign mapCampaign(java.sql.ResultSet rs, int i) throws java.sql.SQLException {
        return new Campaign(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3), rs.getObject(4, UUID.class), rs.getString(5),
                rs.getString(6), rs.getTimestamp(7).toInstant(), rs.getBoolean(8), rs.getTimestamp(9).toInstant(),
                rs.getTimestamp(10) == null ? null : rs.getTimestamp(10).toInstant(), rs.getInt(11), rs.getInt(12), rs.getInt(13));
    }

    public List<Campaign> campaigns() {
        return db.sql(CAMPAIGN_SELECT + " ORDER BY c.created_at DESC").query(this::mapCampaign).list();
    }

    public Campaign campaign(UUID id) {
        return db.sql(CAMPAIGN_SELECT + " WHERE c.id = ?").param(id).query(this::mapCampaign).optional()
                .orElseThrow(() -> ApiException.notFound("Campaign"));
    }

    private static final String ITEM_SELECT = """
            SELECT ri.id, ri.campaign_id, c.name, ri.grant_id, i.id, i.display_name, i.username, i.department, i.status, a.name, e.name, e.risk,
                   g.source, g.granted_at, g.last_used_at, ri.reviewer_id, rv.display_name, ri.recommendation, ri.reasons, ri.decision,
                   ri.comment, ri.decided_at
              FROM review_items ri
              JOIN certification_campaigns c ON c.id = ri.campaign_id
              JOIN access_grants g ON g.id = ri.grant_id
              JOIN identities i ON i.id = g.identity_id
              JOIN entitlements e ON e.id = g.entitlement_id
              JOIN applications a ON a.id = e.app_id
              JOIN identities rv ON rv.id = ri.reviewer_id
            """;

    private Item mapItem(java.sql.ResultSet rs, int n) throws java.sql.SQLException {
        Array reasons = rs.getArray(19);
        return new Item(rs.getObject(1, UUID.class), rs.getObject(2, UUID.class), rs.getString(3), rs.getObject(4, UUID.class),
                rs.getObject(5, UUID.class), rs.getString(6), rs.getString(7), rs.getString(8), rs.getString(9), rs.getString(10),
                rs.getString(11), rs.getString(12), rs.getString(13), rs.getTimestamp(14).toInstant(),
                rs.getTimestamp(15) == null ? null : rs.getTimestamp(15).toInstant(), rs.getObject(16, UUID.class), rs.getString(17),
                rs.getString(18), Arrays.asList((String[]) reasons.getArray()), rs.getString(20), rs.getString(21),
                rs.getTimestamp(22) == null ? null : rs.getTimestamp(22).toInstant());
    }

    public Item item(UUID id) {
        return db.sql(ITEM_SELECT + " WHERE ri.id = ?").param(id).query(this::mapItem).optional().orElseThrow(() -> ApiException.notFound("Review item"));
    }

    public List<Item> items(UUID campaignId, UUID reviewerId) {
        return db.sql(ITEM_SELECT + " WHERE ri.campaign_id = ? AND (?::uuid IS NULL OR ri.reviewer_id = ?::uuid) ORDER BY i.display_name, a.name, e.name")
                .params(campaignId, reviewerId, reviewerId).query(this::mapItem).list();
    }

    /** Open items in active campaigns waiting for this reviewer. */
    public List<Item> forReviewer(UUID reviewerId) {
        return db.sql(ITEM_SELECT + " WHERE ri.reviewer_id = ? AND c.status = 'ACTIVE' ORDER BY c.due_at, i.display_name, a.name")
                .param(reviewerId).query(this::mapItem).list();
    }
}
