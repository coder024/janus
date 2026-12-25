package io.janus.governance;

import io.janus.catalog.Catalog;
import io.janus.common.ApiException;
import io.janus.identity.Identity;
import io.janus.support.IntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class GovernanceIT extends IntegrationTest {

    @Autowired Requests requests;
    @Autowired Certifications certifications;
    @Autowired SeparationOfDuties sod;

    Catalog.Entitlement ent(App app, String value, String approval, Integer maxDays) {
        return catalog.createEntitlement(app.id(), value, value, null, "HIGH", true, approval, maxDays, TEST);
    }

    @Test
    void requestsGoToTheManagerThenTheOwnerAndAreGrantedOnTheLastApproval() {
        App app = app("HIGH");
        Identity owner = person("Finance", null);
        catalog.updateApp(app.id(), null, owner.id(), null, null, TEST);
        Identity manager = person("Support", null);
        Identity agent = person("Support", manager.id());
        var refund = ent(app, "refund-approver", "MANAGER_AND_OWNER", 30);

        var r = requests.create(agent.id(), agent.id(), refund.id(), "Weekend shift needs refunds", 90);
        assertThat(r.durationDays()).isEqualTo(30);                                   // capped by the entitlement
        assertThat(r.approvals()).extracting(Requests.Approval::approverId).containsExactly(manager.id(), owner.id());
        assertThat(requests.waitingOn(owner.id())).noneMatch(x -> x.id().equals(r.id()));   // not their turn yet

        assertThatThrownBy(() -> requests.decide(r.id(), owner.id(), true, null)).hasMessageContaining("waiting for");
        requests.decide(r.id(), manager.id(), true, null);
        assertThat(grants.active(agent.id(), refund.id())).isEmpty();
        var done = requests.decide(r.id(), owner.id(), true, "ok");
        assertThat(done.status()).isEqualTo("APPROVED");
        var g = grants.active(agent.id(), refund.id()).orElseThrow();
        assertThat(g.source()).isEqualTo("REQUEST");
        assertThat(g.expiresAt()).isNotNull();
    }

    @Test
    void denialNeedsAReasonAndEndsTheRequest() {
        App app = app("NORMAL");
        Identity manager = person("Eng", null);
        Identity dev = person("Eng", manager.id());
        var e = ent(app, "deploy", "MANAGER", null);
        var r = requests.create(dev.id(), dev.id(), e.id(), "Ship the payments fix", null);
        assertThatThrownBy(() -> requests.decide(r.id(), manager.id(), false, "")).hasMessageContaining("why");
        assertThat(requests.decide(r.id(), manager.id(), false, "Use the release train").status()).isEqualTo("DENIED");
        assertThat(grants.active(dev.id(), e.id())).isEmpty();
    }

    @Test
    void nobodyApprovesTheirOwnAccess() {
        App app = app("NORMAL");
        Identity owner = person("Eng", null);
        catalog.updateApp(app.id(), null, owner.id(), null, null, TEST);
        var e = ent(app, "admin", "MANAGER", null);
        // The owner has no manager, so the only possible approver would be themselves.
        assertThatThrownBy(() -> requests.create(owner.id(), owner.id(), e.id(), "I own this application", null))
                .isInstanceOf(ApiException.class).hasMessageContaining("nobody to approve");
    }

    @Test
    void managersCanRequestForTheirReportsButNotForAnyone() {
        App app = app("NORMAL");
        Identity manager = person("Eng", null);
        Identity report = person("Eng", manager.id());
        Identity stranger = person("Eng", null);
        var e = ent(app, "wiki", "NONE", null);
        assertThat(requests.create(manager.id(), report.id(), e.id(), "Onboarding to the wiki", null).status()).isEqualTo("APPROVED");
        assertThatThrownBy(() -> requests.create(stranger.id(), report.id(), e.id(), "Onboarding to the wiki", null))
                .hasMessageContaining("direct reports");
    }

    @Test
    void separationOfDutiesBlocksRequestsAndWarnsApprovers() {
        App app = app("HIGH");
        Identity manager = person("Finance", null);
        Identity analyst = person("Finance", manager.id());
        var create = ent(app, "create-payout", "MANAGER", null);
        var approve = ent(app, "approve-payout", "MANAGER", null);
        var report = ent(app, "reports", "MANAGER", null);
        sod.create(unique("payouts"), null, create.id(), approve.id(), "BLOCK", TEST);
        sod.create(unique("reports"), null, create.id(), report.id(), "WARN", TEST);
        grant(analyst, create.id());

        assertThatThrownBy(() -> requests.create(analyst.id(), analyst.id(), approve.id(), "Cover for a colleague", null))
                .hasMessageContaining("Not allowed by");
        assertThatThrownBy(() -> grants.grant(analyst.id(), approve.id(), io.janus.catalog.Grants.GrantOptions.manual(), TEST))
                .hasMessageContaining("Blocked by");
        var warned = requests.create(analyst.id(), analyst.id(), report.id(), "Month-end reporting", null);
        assertThat(warned.sodWarning()).contains("Conflicts with");
        requests.decide(warned.id(), manager.id(), true, "Known, accepted for month end");
        assertThat(sod.violations()).anyMatch(v -> v.identityId().equals(analyst.id()));
    }

    @Test
    void timeLimitedAccessIsRevokedWhenItEnds() {
        App app = app("NORMAL", "temp");
        Identity p = person("Eng", null);
        var g = grants.grant(p.id(), app.ent("temp"), new io.janus.catalog.Grants.GrantOptions("MANUAL", null, null,
                java.time.Instant.now().minusSeconds(5), false), TEST);
        requests.expire();
        assertThat(grants.find(g.id()).orElseThrow().revokedReason()).isEqualTo("Access period ended");
    }

    @Test
    void accessReviewsRecommendFromFactsAndRevokeOnDecision() {
        App app = app("NORMAL", "used", "stale");
        Identity owner = person("Eng", null);
        catalog.updateApp(app.id(), null, owner.id(), null, null, TEST);
        Identity p = person("Eng", null);
        grant(p, app.ent("used"));
        var stale = grant(p, app.ent("stale"));
        db.sql("UPDATE access_grants SET last_used_at = now() - interval '1 day' WHERE identity_id = ? AND entitlement_id = ?").params(p.id(), app.ent("used")).update();
        db.sql("UPDATE access_grants SET granted_at = now() - interval '200 days' WHERE id = ?").param(stale.id()).update();

        var c = certifications.create(unique("review"), "APP_OWNER", app.id(), 7, true, TEST);
        List<Certifications.Item> items = certifications.items(c.id(), null);
        assertThat(items).hasSize(2).allMatch(i -> i.reviewerId().equals(owner.id()));
        var staleItem = items.stream().filter(i -> i.grantId().equals(stale.id())).findFirst().orElseThrow();
        assertThat(staleItem.recommendation()).isEqualTo("REVOKE");
        assertThat(staleItem.reasons()).anyMatch(r -> r.startsWith("Never used"));
        var usedItem = items.stream().filter(i -> !i.grantId().equals(stale.id())).findFirst().orElseThrow();
        assertThat(usedItem.recommendation()).isEqualTo("KEEP");

        assertThatThrownBy(() -> certifications.decide(staleItem.id(), owner.id(), "KEEP", null)).hasMessageContaining("comment");
        certifications.decide(staleItem.id(), owner.id(), "REVOKE", null);
        assertThat(grants.find(stale.id()).orElseThrow().revokedAt()).isNotNull();

        Identity other = person("Eng", null);
        assertThatThrownBy(() -> certifications.decide(usedItem.id(), other.id(), "KEEP", null)).hasMessageContaining("assigned to");
    }

    @Test
    void closingAReviewRevokesWhatNobodyDecided() {
        App app = app("NORMAL", "x");
        Identity owner = person("Eng", null);
        catalog.updateApp(app.id(), null, owner.id(), null, null, TEST);
        Identity p = person("Eng", null);
        var g = grant(p, app.ent("x"));
        var c = certifications.create(unique("review"), "APP_OWNER", app.id(), 7, true, TEST);
        certifications.close(c.id(), TEST);
        assertThat(grants.find(g.id()).orElseThrow().revokedAt()).isNotNull();
        assertThat(certifications.campaign(c.id()).status()).isEqualTo("COMPLETED");
    }

    @Test
    void nobodyReviewsTheirOwnAccess() {
        App app = app("NORMAL", "x");
        Identity owner = person("Eng", null);
        catalog.updateApp(app.id(), null, owner.id(), null, null, TEST);
        Identity ownersBoss = person("Eng", null);
        directory.update(owner.id(), new io.janus.identity.Directory.Attributes(null, null, null, null, null, null, null, null, null,
                ownersBoss.id(), null, null, null), TEST);
        grant(owner, app.ent("x"));
        var c = certifications.create(unique("review"), "APP_OWNER", app.id(), 7, true, TEST);
        UUID reviewer = certifications.items(c.id(), null).getFirst().reviewerId();
        assertThat(reviewer).isEqualTo(ownersBoss.id());
    }
}
