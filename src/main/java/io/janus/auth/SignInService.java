package io.janus.auth;

import io.janus.access.ConditionalAccess;
import io.janus.access.ConditionalAccess.Decision;
import io.janus.access.Risk;
import io.janus.access.SignInLog;
import io.janus.catalog.Catalog;
import io.janus.catalog.Catalog.Application;
import io.janus.catalog.Grants;
import io.janus.identity.Directory;
import io.janus.identity.Identity;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Optional;

/** The decisions shared by password sign-in and single sign-on: assignment, risk, Conditional Access. */
@Service
public class SignInService {

    public record Evaluation(Decision decision, Risk.Assessment risk, ConditionalAccess.Result policies, Application app) {}

    private final Directory directory;
    private final Catalog catalog;
    private final Grants grants;
    private final ConditionalAccess ca;
    private final Risk risk;
    private final SignInLog log;

    private final io.janus.threat.BlockList blocks;

    public SignInService(Directory directory, Catalog catalog, Grants grants, ConditionalAccess ca, Risk risk, SignInLog log,
                         io.janus.threat.BlockList blocks) {
        this.blocks = blocks;
        this.directory = directory;
        this.catalog = catalog;
        this.grants = grants;
        this.ca = ca;
        this.risk = risk;
        this.log = log;
    }

    public Optional<io.janus.threat.BlockList.Block> blocked(String ip) {
        return blocks.find(ip);
    }

    public Optional<Application> app(String clientId) {
        return catalog.appByClientId(clientId);
    }

    public boolean assigned(Identity identity, Application app) {
        return app == null || grants.assignedToApp(identity.id(), app.id());
    }

    public Evaluation evaluate(Identity identity, Application app, String ip) {
        Risk.Assessment r = risk.assess(identity.id(), identity.username(), ip);
        ConditionalAccess.Result result = ca.evaluate(new ConditionalAccess.Context(identity, directory.groupIdsOf(identity.id()), app, ip, r.level()));
        var blocked = blocks.find(ip);
        if (blocked.isPresent()) {
            // An incident response blocked this address: refused whatever the policies say.
            List<ConditionalAccess.PolicyResult> all = new java.util.ArrayList<>();
            all.add(new ConditionalAccess.PolicyResult(null, io.janus.threat.BlockList.describe(blocked.get()), "ON", true, "BLOCK", true,
                    blocked.get().reason()));
            all.addAll(result.policies());
            result = new ConditionalAccess.Result(Decision.BLOCK, all);
        }
        return new Evaluation(result.decision(), r, result, app);
    }

    public void log(Identity identity, String username, Application app, String method, String ip, String ua, String result,
                    String reason, Evaluation eval) {
        log.record(identity == null ? null : identity.id(), username, app == null ? null : app.id(), app == null ? null : app.clientId(),
                method, ip, ua, result, reason, eval == null ? null : eval.risk().level(), eval == null ? List.of() : eval.policies().policies());
    }

    public Optional<Application> appById(java.util.UUID id) {
        if (id == null) return Optional.empty();
        try {
            return Optional.of(catalog.app(id));
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }
}
