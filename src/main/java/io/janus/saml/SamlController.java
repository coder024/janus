package io.janus.saml;

import io.janus.access.ConditionalAccess.Decision;
import io.janus.auth.AuthorizeGuardFilter;
import io.janus.auth.Sessions;
import io.janus.auth.SignInFlow;
import io.janus.auth.SignInService;
import io.janus.catalog.Catalog.Application;
import io.janus.common.ApiException;
import io.janus.common.Crypto;
import io.janus.common.Net;
import io.janus.identity.Directory;
import io.janus.identity.Identity;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.HtmlUtils;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.UUID;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;

/**
 * SAML endpoints. Every SAML sign-in, SP- or IdP-initiated, ends in continueSignIn(), which applies the same
 * checks as OIDC single sign-on: active account, assignment to the app, Conditional Access and step-up MFA.
 */
@RestController
public class SamlController {

    static final String SAML_REQUEST = "janus.samlRequest";

    private final Saml saml;
    private final Sessions sessions;
    private final SignInService signIn;
    private final SignInFlow flow;
    private final Directory directory;

    public SamlController(Saml saml, Sessions sessions, SignInService signIn, SignInFlow flow, Directory directory) {
        this.saml = saml;
        this.sessions = sessions;
        this.signIn = signIn;
        this.flow = flow;
        this.directory = directory;
    }

    @GetMapping(value = "/saml2/metadata", produces = "application/samlmetadata+xml")
    public String metadata() {
        return saml.metadata();
    }

    @GetMapping(value = "/saml2/certificate", produces = "application/x-pem-file")
    public ResponseEntity<String> certificate() {
        return ResponseEntity.ok().header("Content-Disposition", "attachment; filename=\"janus-saml.pem\"").body(saml.certificatePem());
    }

    /**
     * HTTP-POST binding. A cross-site POST arrives without the SameSite=Lax session cookie, so the request is
     * checked here and re-sent to ourselves as an HTTP-Redirect (a top-level GET, which carries the cookie).
     * Nothing is stored in a session on this request, so an existing sign-in isn't disturbed.
     */
    @PostMapping("/saml2/sso")
    public void post(@RequestParam("SAMLRequest") String samlRequest, @RequestParam(name = "RelayState", required = false) String relayState,
                     HttpServletResponse res) throws IOException {
        saml.readRequest(samlRequest, relayState, false);
        byte[] xml = Base64.getMimeDecoder().decode(samlRequest);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (DeflaterOutputStream d = new DeflaterOutputStream(out, new Deflater(Deflater.DEFAULT_COMPRESSION, true))) {
            d.write(xml);
        }
        String url = "/saml2/sso?SAMLRequest=" + enc(Base64.getEncoder().encodeToString(out.toByteArray()))
                + (relayState == null ? "" : "&RelayState=" + enc(relayState));
        res.setStatus(303);
        res.setHeader("Location", url);
    }

    /** HTTP-Redirect binding: the service provider sent the browser here to sign in. */
    @GetMapping("/saml2/sso")
    public void redirect(@RequestParam("SAMLRequest") String samlRequest, @RequestParam(name = "RelayState", required = false) String relayState,
                         HttpServletRequest req, HttpServletResponse res) throws IOException {
        Saml.Request r = saml.readRequest(samlRequest, relayState, true);
        req.getSession().setAttribute(SAML_REQUEST, r);
        continueSignIn(req, res);
    }

    /** IdP-initiated sign-in, the tile in My Access: no AuthnRequest, straight to the app's ACS. */
    @GetMapping("/saml2/idp/{appId}")
    public void idpInitiated(@PathVariable UUID appId, HttpServletRequest req, HttpServletResponse res) throws IOException {
        saml.sp(appId).orElseThrow(() -> ApiException.notFound("SAML application"));
        req.getSession().setAttribute(SAML_REQUEST, new Saml.Request(appId, null, null));
        continueSignIn(req, res);
    }

    /** Where the sign-in page sends the browser once someone has signed in for a SAML app. */
    @GetMapping("/saml2/continue")
    public void resume(HttpServletRequest req, HttpServletResponse res) throws IOException {
        continueSignIn(req, res);
    }

    void continueSignIn(HttpServletRequest req, HttpServletResponse res) throws IOException {
        HttpSession session = req.getSession();
        Saml.Request r = (Saml.Request) session.getAttribute(SAML_REQUEST);
        if (r == null) {
            res.sendRedirect("/");
            return;
        }
        Saml.ServiceProvider sp = saml.sp(r.appId()).orElse(null);
        Application app = signIn.appById(r.appId()).orElse(null);
        if (sp == null || app == null) {
            session.removeAttribute(SAML_REQUEST);
            res.sendRedirect("/signin/blocked?reason=unknown_app");
            return;
        }
        UUID id = Sessions.currentIdentityId();
        Identity identity = id == null ? null : directory.find(id).filter(Identity::active).orElse(null);
        if (identity == null) {
            if (id != null) sessions.signOut(req);
            req.getSession().setAttribute(SAML_REQUEST, r);
            req.getSession().setAttribute(SignInFlow.SAML_TARGET, r.appId());
            res.sendRedirect("/login");
            return;
        }
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        String ip = Net.clientIp(req), ua = Net.userAgent(req);
        Object fresh = session.getAttribute(AuthorizeGuardFilter.FRESH_LOGIN);
        Object freshMethod = session.getAttribute(AuthorizeGuardFilter.FRESH_METHOD);
        session.removeAttribute(AuthorizeGuardFilter.FRESH_LOGIN);
        session.removeAttribute(AuthorizeGuardFilter.FRESH_METHOD);
        String method = freshMethod == null ? "SSO" : freshMethod.toString();

        if (!signIn.assigned(identity, app)) {
            session.removeAttribute(SAML_REQUEST);
            signIn.log(identity, identity.username(), app, method, ip, ua, "NOT_ASSIGNED", "No access to " + app.name(), null);
            res.sendRedirect("/signin/blocked?reason=not_assigned&app=" + enc(app.name()));
            return;
        }
        var eval = signIn.evaluate(identity, app, ip);
        if (eval.decision() == Decision.BLOCK) {
            session.removeAttribute(SAML_REQUEST);
            signIn.log(identity, identity.username(), app, method, ip, ua, "BLOCKED", "Blocked by " + String.join(", ", eval.policies().enforcedNames()), eval);
            res.sendRedirect("/signin/blocked?reason=policy&app=" + enc(app.name()));
            return;
        }
        if (eval.decision() == Decision.REQUIRE_MFA && !Sessions.hasMfa(auth)) {
            String stage = identity.mfaEnrolled() || flow.hasPasskey(identity.id()) ? "MFA" : "MFA_ENROLL";
            session.setAttribute(SignInFlow.SAML_TARGET, app.id());
            sessions.setPending(req, new Sessions.Pending(identity.id(), stage, app.id(), eval.risk().level().name(), null, Instant.now(),
                    new ArrayList<>(Sessions.factors(auth))));
            signIn.log(identity, identity.username(), app, "SSO", ip, ua, "MFA_REQUIRED",
                    "Step-up required by " + String.join(", ", eval.policies().enforcedNames()), eval);
            res.sendRedirect("/login");
            return;
        }
        session.removeAttribute(SAML_REQUEST);
        String xml = saml.response(sp, identity, r.requestId(), Sessions.factors(auth), "_" + Crypto.sha256Hex(session.getId()).substring(0, 32));
        signIn.log(identity, identity.username(), app, method, ip, ua, "SUCCESS",
                fresh != null ? fresh.toString() + " (SAML)" : "Single sign-on with SAML (existing session)", eval);
        autoPost(res, sp.acsUrl(), Base64.getEncoder().encodeToString(xml.getBytes(StandardCharsets.UTF_8)), r.relayState());
    }

    /** The HTTP-POST binding: a form that submits itself to the assertion consumer service. */
    static void autoPost(HttpServletResponse res, String acs, String samlResponse, String relayState) throws IOException {
        String nonce = Crypto.randomToken(16);
        URI u = URI.create(acs);
        String origin = u.getScheme() + "://" + u.getRawAuthority();
        res.setHeader("Content-Security-Policy", "default-src 'none'; script-src 'nonce-" + nonce + "'; style-src 'unsafe-inline'; form-action "
                + origin + "; frame-ancestors 'none'; base-uri 'none'");
        res.setHeader("Cache-Control", "no-store");
        res.setHeader("Referrer-Policy", "no-referrer");
        res.setContentType(MediaType.TEXT_HTML_VALUE);
        res.setCharacterEncoding("UTF-8");
        String html = """
                <!doctype html><html lang="en"><head><meta charset="utf-8"><title>Signing you in</title></head>
                <body style="font-family: system-ui, sans-serif; color: #1f2a33; padding: 48px">
                <form method="post" action="%s" id="saml">
                <input type="hidden" name="SAMLResponse" value="%s">%s
                <noscript><p>Your browser has JavaScript turned off. Press Continue to finish signing in.</p></noscript>
                <button type="submit">Continue</button>
                </form>
                <script nonce="%s">document.getElementById('saml').submit()</script>
                </body></html>
                """.formatted(HtmlUtils.htmlEscape(acs), samlResponse,
                relayState == null ? "" : "\n<input type=\"hidden\" name=\"RelayState\" value=\"" + HtmlUtils.htmlEscape(relayState) + "\">", nonce);
        res.getWriter().write(html);
    }

    static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }
}
