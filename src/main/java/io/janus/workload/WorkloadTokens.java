package io.janus.workload;

import io.janus.catalog.Catalog;
import io.janus.identity.Directory;
import io.janus.identity.Identity;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Decides and shapes every token a workload asks for, at the token endpoint.
 *
 * For itself (client credentials): only scopes it holds now. For a person (token exchange, AI agents
 * allowed to delegate): the person's token must come from the agent's host application, the person must be
 * active, and each scope must be one both the agent and the person are allowed. The token is about the
 * person ("sub") and says the agent is acting ("act", RFC 8693), so APIs and the audit trail see both.
 * Every token issued or refused is recorded.
 */
@Component
public class WorkloadTokens {

    private final Workloads workloads;
    private final Directory directory;
    private final Catalog catalog;
    private final OAuth2AuthorizationService authorizations;
    private final RegisteredClientRepository clients;
    private final Clock clock;
    private final io.janus.threat.BlockList blocks;

    public WorkloadTokens(Workloads workloads, Directory directory, Catalog catalog, OAuth2AuthorizationService authorizations,
                          RegisteredClientRepository clients, Clock clock, io.janus.threat.BlockList blocks) {
        this.blocks = blocks;
        this.workloads = workloads;
        this.directory = directory;
        this.catalog = catalog;
        this.authorizations = authorizations;
        this.clients = clients;
        this.clock = clock;
    }

    /** Returns false when the client isn't a workload (a normal application). */
    public boolean customize(JwtEncodingContext ctx) {
        Optional<Workloads.Workload> found = workloads.byClientId(ctx.getRegisteredClient().getClientId());
        if (found.isEmpty()) return false;
        if (!OAuth2TokenType.ACCESS_TOKEN.equals(ctx.getTokenType())) return true;
        Workloads.Workload w = found.get();
        AuthorizationGrantType grant = ctx.getAuthorizationGrantType();
        String grantName = AuthorizationGrantType.TOKEN_EXCHANGE.equals(grant) ? "TOKEN_EXCHANGE" : "CLIENT_CREDENTIALS";
        List<String> scopes = new ArrayList<>(ctx.getAuthorizedScopes());
        scopes.sort(null);
        UUID person = null;

        var blocked = blocks.find(ip());
        if (blocked.isPresent()) deny(w, grantName, null, scopes, "access_denied", "Requests from " + ip() + " are blocked: " + blocked.get().reason());
        if (!w.usable(clock.instant())) {
            deny(w, grantName, null, scopes, "invalid_client", "SUSPENDED".equals(w.status()) ? w.name() + " is suspended: " + w.statusReason()
                    : "RETIRED".equals(w.status()) ? w.name() + " is retired" : w.name() + " passed its end date; its owner must confirm it's still needed");
        }
        List<String> missing = workloads.notGranted(w.id(), scopes);
        if (!missing.isEmpty()) deny(w, grantName, null, scopes, "invalid_scope", "Not granted: " + String.join(", ", missing));
        if (scopes.isEmpty()) deny(w, grantName, null, scopes, "invalid_scope", "Ask for the scopes you need");

        Map<String, Object> act = new LinkedHashMap<>();
        if (AuthorizationGrantType.TOKEN_EXCHANGE.equals(grant)) {
            if (!w.delegation()) deny(w, grantName, null, scopes, "unauthorized_client", w.name() + " isn't allowed to act for people");
            OAuth2TokenExchangeAuthenticationToken exchange = (OAuth2TokenExchangeAuthenticationToken) ctx.getAuthorizationGrant();
            OAuth2Authorization subject = authorizations.findByToken(exchange.getSubjectToken(), OAuth2TokenType.ACCESS_TOKEN);
            if (subject == null) deny(w, grantName, null, scopes, "invalid_grant", "The person's token isn't one Janus issued, or it ended");
            try {
                person = UUID.fromString(subject.getPrincipalName());
            } catch (IllegalArgumentException e) {
                deny(w, grantName, null, scopes, "invalid_grant", "Agents can only act for people, not for other workloads");
            }
            RegisteredClient from = clients.findById(subject.getRegisteredClientId());
            String hostClient = w.hostAppId() == null ? null : catalog.app(w.hostAppId()).clientId();
            if (from == null || hostClient == null || !hostClient.equals(from.getClientId())) {
                deny(w, grantName, person, scopes, "invalid_grant", "The person signed in to another application, not " + w.hostAppName());
            }
            Identity who = directory.find(person).orElse(null);
            if (who == null || !who.active()) deny(w, grantName, person, scopes, "invalid_grant", "That person can't sign in any more");
            List<String> theyLack = workloads.deniedForPerson(person, scopes);
            if (!theyLack.isEmpty()) {
                deny(w, grantName, person, scopes, "invalid_scope", who.displayName() + " isn't allowed " + String.join(", ", theyLack)
                        + ", so the agent can't do it for them");
            }
            act.put("sub", w.clientId());
            act.put("workload_id", w.id().toString());
            act.put("kind", w.kind());
            ctx.getClaims().claim("act", act);
            ctx.getClaims().claim("email", who.username());
        } else {
            ctx.getClaims().claim("workload_kind", w.kind());
        }
        ctx.getClaims().claim("workload_id", w.id().toString());
        ctx.getClaims().claim("client_id", w.clientId());
        ctx.getClaims().claim("owner", w.ownerName());
        ctx.getClaims().audience(new ArrayList<>(workloads.audiences(scopes)));   // mutable: stored tokens are read back with Jackson
        workloads.recordToken(w, grantName, person, scopes, true, null, ip());
        return true;
    }

    void deny(Workloads.Workload w, String grant, UUID person, List<String> scopes, String code, String reason) {
        workloads.recordToken(w, grant, person, scopes, false, reason.length() > 290 ? reason.substring(0, 290) : reason, ip());
        throw new OAuth2AuthenticationException(new OAuth2Error(code, reason, null));
    }

    static String ip() {
        if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes a) {
            HttpServletRequest r = a.getRequest();
            return io.janus.common.Net.clientIp(r);
        }
        return null;
    }
}
