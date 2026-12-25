package io.janus.auth;

import io.janus.access.ConditionalAccess.Decision;
import io.janus.catalog.Catalog.Application;
import io.janus.common.Net;
import io.janus.identity.Directory;
import io.janus.identity.Identity;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

/**
 * Runs before every /oauth2/authorize request from a signed-in browser (single sign-on), so access is
 * decided per application and not only at password time:
 *  - the identity must be assigned to the application (hold at least one of its entitlements);
 *  - Conditional Access is evaluated for this app, IP and current risk;
 *  - BLOCK stops the sign-in; REQUIRE_MFA without MFA in this session asks for a code (step-up).
 * Unknown clients and unauthenticated requests pass through: the authorization server handles those.
 */
public class AuthorizeGuardFilter extends OncePerRequestFilter {

    public static final String FRESH_LOGIN = "janus.freshLogin";
    public static final String FRESH_METHOD = "janus.freshMethod";

    private final SignInService signIn;
    private final Directory directory;
    private final Sessions sessions;
    private final SignInFlow flow;
    private final HttpSessionRequestCache requestCache = new HttpSessionRequestCache();

    public AuthorizeGuardFilter(SignInService signIn, Directory directory, Sessions sessions, SignInFlow flow) {
        this.flow = flow;
        this.signIn = signIn;
        this.directory = directory;
        this.sessions = sessions;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest req) {
        return !"/oauth2/authorize".equals(req.getRequestURI()) || !"GET".equals(req.getMethod());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws ServletException, IOException {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        UUID id = Sessions.currentIdentityId();
        String clientId = req.getParameter("client_id");
        Optional<Application> app = signIn.app(clientId);
        if (id == null || app.isEmpty()) {
            chain.doFilter(req, res);
            return;
        }
        Optional<Identity> who = directory.find(id);
        if (who.isEmpty() || !who.get().active()) {
            sessions.signOut(req);
            chain.doFilter(req, res);
            return;
        }
        Identity identity = who.get();
        String ip = Net.clientIp(req), ua = Net.userAgent(req);
        Object fresh = req.getSession().getAttribute(FRESH_LOGIN);
        Object freshMethod = req.getSession().getAttribute(FRESH_METHOD);
        req.getSession().removeAttribute(FRESH_LOGIN);
        req.getSession().removeAttribute(FRESH_METHOD);
        String method = freshMethod == null ? "SSO" : freshMethod.toString();
        Application a = app.get();

        if (!signIn.assigned(identity, app.get())) {
            signIn.log(identity, identity.username(), a, method, ip, ua, "NOT_ASSIGNED", "No access to " + a.name(), null);
            res.sendRedirect("/signin/blocked?reason=not_assigned&app=" + enc(app.get().name()));
            return;
        }
        var eval = signIn.evaluate(identity, app.get(), ip);
        if (eval.decision() == Decision.BLOCK) {
            signIn.log(identity, identity.username(), a, method, ip, ua, "BLOCKED",
                    "Blocked by " + String.join(", ", eval.policies().enforcedNames()), eval);
            res.sendRedirect("/signin/blocked?reason=policy&app=" + enc(app.get().name()));
            return;
        }
        if (eval.decision() == Decision.REQUIRE_MFA && !Sessions.hasMfa(auth)) {
            requestCache.saveRequest(req, res);
            String stage = identity.mfaEnrolled() || flow.hasPasskey(identity.id()) ? "MFA" : "MFA_ENROLL";
            sessions.setPending(req, new Sessions.Pending(identity.id(), stage, a.id(), eval.risk().level().name(), null, Instant.now(),
                    new java.util.ArrayList<>(Sessions.factors(auth))));
            signIn.log(identity, identity.username(), a, "SSO", ip, ua, "MFA_REQUIRED",
                    "Step-up required by " + String.join(", ", eval.policies().enforcedNames()), eval);
            res.sendRedirect("/login");
            return;
        }
        signIn.log(identity, identity.username(), a, method, ip, ua, "SUCCESS",
                fresh != null ? fresh.toString() : "Single sign-on (existing session)", eval);
        chain.doFilter(req, res);
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }
}
