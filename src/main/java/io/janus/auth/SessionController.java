package io.janus.auth;

import io.janus.auth.SignInFlow.Step;
import io.janus.catalog.Catalog.Application;
import io.janus.common.ApiException;
import io.janus.common.Audit.Actor;
import io.janus.common.JanusProperties;
import io.janus.common.Net;
import io.janus.identity.Directory;
import io.janus.identity.Identity;
import io.janus.mail.Emails;
import io.janus.mail.Mailer;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * The sign-in API behind the login page: password, MFA (or MFA enrolment), activation, password reset.
 * Passkeys and upstream providers have their own controllers; all of them continue through SignInFlow.
 */
@RestController
@RequestMapping("/api/session")
public class SessionController {

    /** Compared against when the username doesn't exist, so a wrong username takes as long as a wrong password. */
    private final String dummyHash;

    private final Directory directory;
    private final Sessions sessions;
    private final SignInService signIn;
    private final SignInFlow flow;
    private final Mfa mfa;
    private final PasswordEncoder passwords;
    private final JdbcClient db;
    private final JanusProperties props;
    private final Mailer mailer;
    private final Emails emails;

    public SessionController(Directory directory, Sessions sessions, SignInService signIn, SignInFlow flow, Mfa mfa,
                             PasswordEncoder passwords, JdbcClient db, JanusProperties props, Mailer mailer, Emails emails) {
        this.directory = directory;
        this.sessions = sessions;
        this.signIn = signIn;
        this.flow = flow;
        this.mfa = mfa;
        this.passwords = passwords;
        this.db = db;
        this.props = props;
        this.mailer = mailer;
        this.emails = emails;
        this.dummyHash = passwords.encode("janus-timing-equaliser");
    }

    public record Me(UUID id, String username, String displayName, String consoleRole, boolean mfa, boolean mfaEnrolled,
                     long directReports) {}

    /** pending: MFA or MFA_ENROLL. mfaMethods: what the person can use for the second step. */
    public record State(boolean authenticated, Me me, String pending, List<String> mfaMethods, String appName) {}

    @GetMapping
    public State state(HttpServletRequest req, HttpServletResponse res) {
        Sessions.Pending p = sessions.pending(req);
        String appName = flow.targetApp(req, res).map(Application::name).orElse(null);
        UUID id = Sessions.currentIdentityId();
        Me me = id == null ? null : directory.find(id).map(this::me).orElse(null);
        List<String> methods = List.of();
        if (p != null && "MFA".equals(p.stage())) {
            Identity i = directory.get(p.identityId());
            methods = new java.util.ArrayList<>();
            if (i.mfaEnrolled()) methods.add("TOTP");
            if (flow.hasPasskey(i.id())) methods.add("PASSKEY");
        }
        return new State(me != null, me, p == null ? null : p.stage(), methods, appName);
    }

    private Me me(Identity i) {
        var auth = SecurityContextHolder.getContext().getAuthentication();
        long reports = db.sql("SELECT count(*) FROM identities WHERE manager_id = ? AND status <> 'TERMINATED'").param(i.id()).query(Long.class).single();
        return new Me(i.id(), i.username(), i.displayName(), i.consoleRole(), Sessions.hasMfa(auth), i.mfaEnrolled(), reports);
    }

    public record Login(@NotBlank @Size(max = 254) String username, @NotBlank @Size(max = 128) String password) {}

    /** next: DONE (go to redirect), MFA (enter a code or use a passkey) or MFA_ENROLL (set up an authenticator first). */
    @PostMapping("/login")
    public Step login(@Valid @RequestBody Login body, HttpServletRequest req, HttpServletResponse res) {
        String ip = Net.clientIp(req), ua = Net.userAgent(req);
        Application app = flow.targetApp(req, res).orElse(null);
        Optional<Identity> found = directory.findByUsername(body.username());
        var blocked = signIn.blocked(ip);
        if (blocked.isPresent()) {
            // Checked before the password, so a blocked attacker learns nothing and can't keep guessing.
            signIn.log(found.orElse(null), body.username(), app, "PASSWORD", ip, ua, "BLOCKED", io.janus.threat.BlockList.describe(blocked.get()), null);
            throw new ApiException(HttpStatus.FORBIDDEN, "BLOCKED_BY_POLICY", "Your organisation's access policy blocked this sign-in.");
        }

        long recentFailures = db.sql("""
                SELECT count(*) FROM sign_in_events WHERE lower(username) = lower(?) AND result IN ('FAILURE', 'MFA_FAILED')
                   AND at > now() - interval '15 minutes'
                """).param(body.username().strip()).query(Long.class).single();
        if (recentFailures >= props.session().maxFailedSignIns()) {
            signIn.log(found.orElse(null), body.username(), app, "PASSWORD", ip, ua, "BLOCKED", "Too many failed attempts", null);
            throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, "LOCKED_OUT", "Too many failed attempts. Try again in 15 minutes.");
        }
        boolean ok = found.isPresent() && directory.checkPassword(found.get().id(), body.password());
        if (found.isEmpty()) passwords.matches(body.password(), dummyHash);
        if (!ok) {
            signIn.log(found.orElse(null), body.username(), app, "PASSWORD", ip, ua, "FAILURE", "Wrong username or password", null);
            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS", "Username or password is incorrect");
        }
        return flow.proceed(found.get(), List.of("PASSWORD"), req, res);
    }

    public record Code(@NotBlank @Size(max = 12) String code) {}

    @PostMapping("/mfa")
    public Step verifyMfa(@Valid @RequestBody Code body, HttpServletRequest req, HttpServletResponse res) {
        Sessions.Pending p = requirePending(req, "MFA");
        Identity identity = directory.get(p.identityId());
        Application app = signIn.appById(p.appId()).orElse(null);
        if (!mfa.verify(identity.id(), body.code())) {
            signIn.log(identity, identity.username(), app, SignInFlow.method(p.factors()), Net.clientIp(req), Net.userAgent(req), "MFA_FAILED", "Wrong or reused code", null);
            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_CODE", "That code didn't work. Wait for a new one and try again.");
        }
        return secondFactorDone(identity, p, "TOTP", req, res);
    }

    /** After the second factor (code or passkey): re-check everything with MFA satisfied. */
    public Step secondFactorDone(Identity identity, Sessions.Pending p, String factor, HttpServletRequest req, HttpServletResponse res) {
        // The target app is still known: OIDC from the saved request, SAML from the session.
        sessions.clearPending(req);
        List<String> factors = new java.util.ArrayList<>(p.factors() == null || p.factors().isEmpty() ? List.of("PASSWORD") : p.factors());
        if (!factors.contains(factor)) factors.add(factor);
        return flow.proceed(identity, factors, req, res);
    }

    public record Enrollment(String secret, String uri, String account) {}

    @PostMapping("/mfa/enroll")
    public Enrollment startEnroll(HttpServletRequest req) {
        Sessions.Pending p = requirePending(req, "MFA_ENROLL");
        Identity identity = directory.get(p.identityId());
        String secret = p.enrollSecret() != null ? p.enrollSecret() : Totp.newSecret();
        sessions.setPending(req, p.withEnrollSecret(secret));
        return new Enrollment(secret, Totp.uri(props.orgName() == null || props.orgName().isBlank() ? "Janus" : props.orgName(),
                identity.username(), secret), identity.username());
    }

    @PostMapping("/mfa/enroll/verify")
    public Step finishEnroll(@Valid @RequestBody Code body, HttpServletRequest req, HttpServletResponse res) {
        Sessions.Pending p = requirePending(req, "MFA_ENROLL");
        if (p.enrollSecret() == null) throw ApiException.badRequest("NO_ENROLLMENT", "Start enrolment first");
        Identity identity = directory.get(p.identityId());
        if (!mfa.enroll(identity.id(), identity.username(), p.enrollSecret(), body.code(), new Actor(identity.id(), identity.username()))) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_CODE", "That code didn't match. Check the time on your phone and try again.");
        }
        return secondFactorDone(directory.get(identity.id()), p, "TOTP", req, res);
    }

    @PostMapping("/logout")
    public Map<String, Object> logout(HttpServletRequest req) {
        sessions.signOut(req);
        return Map.of("signedOut", true);
    }

    // ------------------------------------------------------------------ activation (first password)
    public record ActivationInfo(String username, String displayName) {}

    @GetMapping("/activation")
    public ActivationInfo activationInfo(@RequestParam String token, @RequestParam(defaultValue = "ACTIVATION") String purpose) {
        String kind = "PASSWORD_RESET".equals(purpose) ? "PASSWORD_RESET" : "ACTIVATION";
        UUID id = directory.peekToken(token, kind).orElseThrow(() ->
                ApiException.badRequest("INVALID_LINK", "This link has expired or was already used. Ask for a new one."));
        Identity i = directory.get(id);
        return new ActivationInfo(i.username(), i.displayName());
    }

    public record Activate(@NotBlank String token, @NotBlank @Size(max = 128) String password) {}

    @PostMapping("/activation")
    public Map<String, Object> activate(@Valid @RequestBody Activate body) {
        UUID id = directory.peekToken(body.token(), "ACTIVATION").orElseThrow(() ->
                ApiException.badRequest("INVALID_LINK", "This activation link has expired or was already used."));
        Identity identity = directory.get(id);
        if ("TERMINATED".equals(identity.status()) || "SUSPENDED".equals(identity.status())) {
            throw ApiException.forbidden("ACCOUNT_DISABLED", "This account can't be activated.");
        }
        Directory.checkPasswordStrength(body.password(), identity.username());
        directory.consumeToken(body.token(), "ACTIVATION");
        directory.setPassword(id, body.password(), new Actor(id, identity.username()));
        return Map.of("activated", true, "username", identity.username());
    }

    // ------------------------------------------------------------------ forgotten passwords
    public record ResetRequest(@NotBlank @Size(max = 254) String username) {}

    /**
     * Emails a one-hour reset link. Always answers the same way, so it can't be used to find out which
     * addresses have accounts. At most 3 links an hour per account.
     */
    @PostMapping("/password-reset")
    public Map<String, Object> requestReset(@Valid @RequestBody ResetRequest body) {
        if (!mailer.enabled()) {
            throw ApiException.unprocessable("EMAIL_OFF", "Password reset by email isn't set up. Ask your IT team for an activation link.");
        }
        directory.findByUsername(body.username()).filter(Identity::active).ifPresent(i -> {
            long recent = db.sql("SELECT count(*) FROM identity_tokens WHERE identity_id = ? AND purpose = 'PASSWORD_RESET' AND created_at > now() - interval '1 hour'")
                    .param(i.id()).query(Long.class).single();
            if (recent >= 3) return;
            String token = directory.issueToken(i.id(), "PASSWORD_RESET", Directory.RESET_TTL);
            mailer.send(emails.passwordReset(i.username(), i.givenName() != null ? i.givenName() : i.displayName(),
                    props.issuer().replaceAll("/+$", "") + "/reset-password?token=" + token));
        });
        return Map.of("sent", true);
    }

    @PostMapping("/password-reset/confirm")
    public Map<String, Object> confirmReset(@Valid @RequestBody Activate body) {
        UUID id = directory.peekToken(body.token(), "PASSWORD_RESET").orElseThrow(() ->
                ApiException.badRequest("INVALID_LINK", "This reset link has expired or was already used. Ask for a new one."));
        Identity identity = directory.get(id);
        if (!identity.active()) throw ApiException.forbidden("ACCOUNT_DISABLED", "This account can't sign in.");
        Directory.checkPasswordStrength(body.password(), identity.username());
        directory.consumeToken(body.token(), "PASSWORD_RESET");
        Actor actor = new Actor(id, identity.username());
        directory.setPassword(id, body.password(), actor);
        directory.signOutEverywhere(id, actor);
        return Map.of("reset", true);
    }

    /** What the sign-in page can offer: password reset by email, and "Sign in with ..." buttons. */
    public record Options(boolean passwordReset, String orgName, List<Map<String, Object>> providers) {}

    @GetMapping("/options")
    public Options options() {
        List<Map<String, Object>> providers = db.sql("SELECT id, name, kind FROM identity_providers WHERE enabled ORDER BY name")
                .query((rs, i) -> Map.<String, Object>of("id", rs.getObject(1, UUID.class), "name", rs.getString(2), "kind", rs.getString(3))).list();
        return new Options(mailer.enabled(), props.orgName() == null ? "" : props.orgName(), providers);
    }

    // ------------------------------------------------------------------ helpers
    public Sessions.Pending requirePending(HttpServletRequest req, String stage) {
        Sessions.Pending p = sessions.pending(req);
        if (p == null || !p.stage().equals(stage)) {
            throw ApiException.badRequest("NO_SIGN_IN", "Your sign-in timed out. Start again.");
        }
        return p;
    }
}
