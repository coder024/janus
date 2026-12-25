package io.janus.workload;

import io.janus.identity.Identity;
import io.janus.support.Browser;
import io.janus.support.IntegrationTest;
import io.janus.support.Oidc;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

/** Service accounts and AI agents: least-privilege tokens, acting for a person, the kill switch, owners leaving. */
class WorkloadIT extends IntegrationTest {

    @Autowired Workloads workloads;

    record Setup(App app, Workloads.Scope read, Workloads.Scope refund) {}

    Setup kosh() {
        App app = app("NORMAL", "viewer", "refunds-agent");
        var read = workloads.createScope(app.app().id(), "payments.read", "Read payments", "LOW", null, TEST);
        var refund = workloads.createScope(app.app().id(), "refunds.create", "Issue refunds", "HIGH", app.ent("refunds-agent"), TEST);
        return new Setup(app, read, refund);
    }

    Workloads.Created agent(Identity owner, Setup s, boolean delegation) {
        return workloads.create(new Workloads.Input(unique("support-agent"), "AI_AGENT", "Answers payment questions for the support team",
                "PRODUCTION", owner.id(), null, delegation, delegation ? s.app().app().id() : null, "claude-sonnet-5-5", "MCP", null, null), TEST);
    }

    Browser.Res token(Workloads.Created w, Map<String, String> form) {
        String basic = "Basic " + Base64.getEncoder().encodeToString((w.workload().clientId() + ":" + w.clientSecret()).getBytes());
        return browser().postForm("/oauth2/token", form, "Authorization", basic);
    }

    Browser.Res clientCredentials(Workloads.Created w, String scope) {
        return token(w, Map.of("grant_type", "client_credentials", "scope", scope));
    }

    Map<String, Object> claims(Browser.Res r) {
        return new Oidc(browser(), "x", "y").verify(r.json().get("access_token").asString());
    }

    String lastEvent(UUID workloadId) {
        var e = workloads.events(workloadId, 1).getFirst();
        return e.result() + ": " + e.reason();
    }

    @Test
    void aWorkloadGetsShortLivedTokensForOnlyTheScopesItHolds() {
        Setup s = kosh();
        Identity owner = person("Engineering", null);
        var w = agent(owner, s, false);
        workloads.grant(w.workload().id(), s.read().id(), "Looks up payments to answer customers", null, TEST);

        var r = clientCredentials(w, s.read().name());
        assertThat(r.status()).as(r.body()).isEqualTo(200);
        assertThat(r.json().get("expires_in").asLong()).isLessThanOrEqualTo(300); // agents: 5 minutes
        Map<String, Object> c = claims(r);
        assertThat(c.get("sub")).isEqualTo(w.workload().clientId());
        assertThat(c.get("workload_id")).isEqualTo(w.workload().id().toString());
        assertThat(c.get("aud")).isEqualTo(List.of(Workloads.prefix(s.app().app().name())));
        assertThat(c.get("scope").toString()).contains("payments.read");
        assertThat(workloads.grants(w.workload().id()).getFirst().uses()).isEqualTo(1);

        // A scope it doesn't hold.
        r = clientCredentials(w, s.refund().name());
        assertThat(r.status()).isEqualTo(400);
        assertThat(r.json().get("error").asString()).isEqualTo("invalid_scope");

        // The kill switch: suspended, no tokens; the refusal is recorded with the reason.
        workloads.suspend(w.workload().id(), "Answering with other customers' data", TEST);
        r = clientCredentials(w, s.read().name());
        assertThat(r.json().get("error").asString()).as(r.body()).isEqualTo("invalid_client");
        assertThat(lastEvent(w.workload().id())).isEqualTo("DENIED: " + w.workload().name() + " is suspended: Answering with other customers' data");
    }

    @Test
    void highRiskScopesAlwaysEndAndNeedAReason() {
        Setup s = kosh();
        var w = agent(person("Engineering", null), s, true);
        var e = catchThrowableOfType(io.janus.common.ApiException.class,
                () -> workloads.grant(w.workload().id(), s.refund().id(), "short", null, TEST));
        assertThat(e.code()).isEqualTo("JUSTIFICATION_REQUIRED");
        e = catchThrowableOfType(io.janus.common.ApiException.class, () -> workloads.grant(w.workload().id(), s.refund().id(),
                "Refunds duplicate charges the customer asks about", Instant.now().plus(Duration.ofDays(200)), TEST));
        assertThat(e.code()).isEqualTo("HIGH_RISK_TOO_LONG");
        var granted = workloads.grant(w.workload().id(), s.refund().id(), "Refunds duplicate charges the customer asks about", null, TEST);
        assertThat(workloads.grants(granted.id()).getFirst().expiresAt()).isBefore(Instant.now().plus(Duration.ofDays(31)));
    }

    @Test
    void anAgentActingForAPersonGetsOnlyWhatBothAreAllowed() {
        Setup s = kosh();
        Identity owner = person("Engineering", null);
        var w = agent(owner, s, true);
        workloads.grant(w.workload().id(), s.read().id(), "Looks up payments to answer customers", null, TEST);
        workloads.grant(w.workload().id(), s.refund().id(), "Refunds duplicate charges the customer asks about", null, TEST);

        // Priya uses the host app and can see payments, but can't issue refunds herself.
        Identity priya = person("Support", null);
        grant(priya, s.app().ent("viewer"));
        String userToken = signInAndGetAccessToken(s.app(), priya);

        var r = token(w, Map.of("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange", "subject_token", userToken,
                "subject_token_type", "urn:ietf:params:oauth:token-type:access_token", "scope", s.read().name()));
        assertThat(r.status()).as(r.body()).isEqualTo(200);
        Map<String, Object> c = claims(r);
        assertThat(c.get("sub")).isEqualTo(priya.id().toString());        // about Priya...
        assertThat(c.get("act").toString()).contains(w.workload().clientId()); // ...with the agent acting
        assertThat(lastEvent(w.workload().id())).isEqualTo("ISSUED: null");
        assertThat(workloads.events(w.workload().id(), 1).getFirst().onBehalfOf()).isEqualTo(priya.id());

        // The agent holds refunds.create, Priya doesn't: so it can't refund for her.
        r = token(w, Map.of("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange", "subject_token", userToken,
                "subject_token_type", "urn:ietf:params:oauth:token-type:access_token", "scope", s.refund().name()));
        assertThat(r.json().get("error").asString()).as(r.body()).isEqualTo("invalid_scope");
        assertThat(lastEvent(w.workload().id())).contains("isn't allowed " + s.refund().name());

        // An agent without delegation can't use a person's token at all.
        var solo = agent(owner, s, false);
        workloads.grant(solo.workload().id(), s.read().id(), "Looks up payments for nightly reports", null, TEST);
        r = token(solo, Map.of("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange", "subject_token", userToken,
                "subject_token_type", "urn:ietf:params:oauth:token-type:access_token", "scope", s.read().name()));
        assertThat(r.status()).isIn(400, 401);
    }

    @Test
    void whenTheOwnerLeavesTheWorkloadMovesToTheirManagerOrIsSuspended() {
        Setup s = kosh();
        Identity manager = person("Engineering", null);
        Identity owner = person("Engineering", manager.id());
        var managed = agent(owner, s, false);
        Identity loner = person("Engineering", null);
        var orphan = agent(loner, s, false);

        lifecycle.leave(owner.id(), "Resigned", TEST);
        lifecycle.leave(loner.id(), "Resigned", TEST);

        assertThat(workloads.get(managed.workload().id()).ownerId()).isEqualTo(manager.id());
        var o = workloads.get(orphan.workload().id());
        assertThat(o.status()).isEqualTo("SUSPENDED");
        assertThat(o.statusReason()).contains("left");
    }

    @Test
    void unusedScopesAndAgentsActingAloneShowUpAsFindings() {
        Setup s = kosh();
        var w = agent(person("Engineering", null), s, false);
        workloads.grant(w.workload().id(), s.refund().id(), "Refunds duplicate charges the customer asks about", null, TEST);
        db.sql("UPDATE workload_grants SET granted_at = now() - interval '45 days' WHERE workload_id = ?").param(w.workload().id()).update();
        var mine = workloads.findings().stream().filter(f -> w.workload().id().equals(f.workloadId())).map(Workloads.Finding::type).toList();
        assertThat(mine).contains("UNUSED_SCOPE", "AGENT_ACTS_ALONE");
    }

    String signInAndGetAccessToken(App app, Identity who) {
        Oidc oidc = new Oidc(browser(), app.clientId(), app.secret());
        Browser.Res r = oidc.authorize();
        Browser.Res step = oidc.browser.postJson("/api/session/login", Map.of("username", who.username(), "password", PASSWORD));
        Browser.Res back = oidc.resume(step.json().get("redirect").asString());
        Browser.Res tokens = oidc.token(Oidc.code(back));
        assertThat(tokens.status()).as(tokens.body()).isEqualTo(200);
        return tokens.json().get("access_token").asString();
    }
}
