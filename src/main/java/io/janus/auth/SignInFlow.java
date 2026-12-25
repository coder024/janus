package io.janus.auth;

import io.janus.access.ConditionalAccess.Decision;
import io.janus.catalog.Catalog.Application;
import io.janus.common.ApiException;
import io.janus.common.Net;
import io.janus.identity.Identity;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * What happens after someone proves who they are, whatever the method (password, passkey, Microsoft or
 * Google): the target application's assignment, Conditional Access, MFA if required, then the session and
 * the way back to the app. Every method gets exactly the same checks.
 */
@Component
public class SignInFlow {

    /** Set when a SAML request sent the browser to sign in; OIDC requests are found in the saved request. */
    public static final String SAML_TARGET = "janus.samlTarget";

    public record Step(String next, String redirect, String appName) {}

    private final SignInService signIn;
    private final Sessions sessions;
    private final JdbcClient db;
    private final RequestCache requestCache = new HttpSessionRequestCache();

    public SignInFlow(SignInService signIn, Sessions sessions, JdbcClient db) {
        this.signIn = signIn;
        this.sessions = sessions;
        this.db = db;
    }

    /** The application this sign-in is for, if any: from a SAML request or the saved /oauth2/authorize request. */
    public Optional<Application> targetApp(HttpServletRequest req, HttpServletResponse res) {
        HttpSession s = req.getSession(false);
        if (s == null) return Optional.empty();
        Sessions.Pending p = sessions.pending(req);
        if (p != null && p.appId() != null) return signIn.appById(p.appId());
        Object saml = s.getAttribute(SAML_TARGET);
        if (saml instanceof UUID id) return signIn.appById(id);
        SavedRequest saved = requestCache.getRequest(req, res);
        if (saved == null) return Optional.empty();
        String[] v = saved.getParameterValues("client_id");
        return v == null || v.length == 0 ? Optional.empty() : signIn.app(v[0]);
    }

    /**
     * Continues after a first factor. mfaDone: the method already counts as MFA (a passkey with user
     * verification, or a trusted upstream MFA claim). Throws ApiException when the sign-in can't go on.
     */
    public Step proceed(Identity identity, List<String> factors, HttpServletRequest req, HttpServletResponse res) {
        boolean mfaDone = Sessions.isMfa(factors);
        String method = method(factors);
        String ip = Net.clientIp(req), ua = Net.userAgent(req);
        Application app = targetApp(req, res).orElse(null);
        if (!identity.active()) {
            signIn.log(identity, identity.username(), app, method, ip, ua, "BLOCKED", "Account is " + identity.status().toLowerCase(), null);
            throw new ApiException(HttpStatus.FORBIDDEN, "ACCOUNT_DISABLED", "This account can't sign in. Contact your administrator.");
        }
        if (app != null && !signIn.assigned(identity, app)) {
            signIn.log(identity, identity.username(), app, method, ip, ua, "NOT_ASSIGNED", "No access to " + app.name(), null);
            throw new ApiException(HttpStatus.FORBIDDEN, "NOT_ASSIGNED", "You don't have access to " + app.name() + ". Request it in My Access.");
        }
        var eval = signIn.evaluate(identity, app, ip);
        if (eval.decision() == Decision.BLOCK) {
            signIn.log(identity, identity.username(), app, method, ip, ua, "BLOCKED", "Blocked by " + String.join(", ", eval.policies().enforcedNames()), eval);
            throw new ApiException(HttpStatus.FORBIDDEN, "BLOCKED_BY_POLICY", "Your organisation's access policy blocked this sign-in.");
        }
        if (eval.decision() == Decision.REQUIRE_MFA && !mfaDone) {
            String stage = identity.mfaEnrolled() || hasPasskey(identity.id()) ? "MFA" : "MFA_ENROLL";
            sessions.setPending(req, new Sessions.Pending(identity.id(), stage, app == null ? null : app.id(), eval.risk().level().name(),
                    null, Instant.now(), new java.util.ArrayList<>(factors)));
            signIn.log(identity, identity.username(), app, method, ip, ua, "MFA_REQUIRED",
                    "Required by " + String.join(", ", eval.policies().enforcedNames()), eval);
            return new Step(stage, null, app == null ? null : app.name());
        }
        return complete(identity, factors, app, eval, req, res);
    }

    /** How the person started signing in, for the log: PASSWORD, PASSKEY or FEDERATED. */
    public static String method(List<String> factors) {
        if (factors.isEmpty()) return "PASSWORD";
        return switch (factors.getFirst()) {
            case "WEBAUTHN" -> "PASSKEY";
            case "FEDERATED" -> "FEDERATED";
            default -> "PASSWORD";
        };
    }

    static String describe(List<String> factors) {
        List<String> words = new java.util.ArrayList<>();
        for (String f : factors) {
            words.add(switch (f) {
                case "PASSWORD" -> "Password";
                case "TOTP" -> "authenticator code";
                case "WEBAUTHN" -> "Passkey";
                case "FEDERATED" -> "Upstream provider";
                case "UPSTREAM_MFA" -> "provider's MFA";
                default -> f.toLowerCase();
            });
        }
        String s = String.join(" and ", words);
        return s.isEmpty() ? "Signed in" : Character.toUpperCase(s.charAt(0)) + s.substring(1);
    }

    /** Starts the session and works out where the browser goes next. */
    public Step complete(Identity identity, List<String> factors, Application app, SignInService.Evaluation eval,
                         HttpServletRequest req, HttpServletResponse res) {
        sessions.signIn(identity, factors, req, res);
        db.sql("UPDATE identities SET last_login_at = now() WHERE id = ?").param(identity.id()).update();
        String how = describe(factors);
        String method = method(factors);
        HttpSession s = req.getSession();
        Object saml = s.getAttribute(SAML_TARGET);
        if (app == null) {
            // Signing in to Janus itself. Sign-ins to apps are logged when the app's request is authorised.
            signIn.log(identity, identity.username(), null, method, Net.clientIp(req), Net.userAgent(req), "SUCCESS", how, eval);
        } else {
            s.setAttribute(AuthorizeGuardFilter.FRESH_LOGIN, how);
            s.setAttribute(AuthorizeGuardFilter.FRESH_METHOD, method);
        }
        if (saml != null) {
            s.removeAttribute(SAML_TARGET);
            return new Step("DONE", "/saml2/continue", null);
        }
        SavedRequest saved = requestCache.getRequest(req, res);
        String redirect = saved != null ? saved.getRedirectUrl() : "/";
        if (saved != null) requestCache.removeRequest(req, res);
        return new Step("DONE", redirect, null);
    }

    public boolean hasPasskey(UUID identityId) {
        return db.sql("SELECT EXISTS (SELECT 1 FROM webauthn_credentials WHERE identity_id = ?)").param(identityId).query(Boolean.class).single();
    }
}
