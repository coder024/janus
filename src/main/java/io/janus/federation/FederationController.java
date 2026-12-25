package io.janus.federation;

import io.janus.access.SignInLog;
import io.janus.auth.Sessions;
import io.janus.auth.SignInFlow;
import io.janus.common.ApiException;
import io.janus.common.Net;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/** Browser redirects for "Sign in with ...". Errors come back to the sign-in page as a message. */
@RestController
public class FederationController {

    private final Federation federation;
    private final SignInFlow flow;
    private final Sessions sessions;
    private final SignInLog log;

    public FederationController(Federation federation, SignInFlow flow, Sessions sessions, SignInLog log) {
        this.federation = federation;
        this.flow = flow;
        this.sessions = sessions;
        this.log = log;
    }

    @GetMapping("/federation/{providerId}/start")
    public void start(@PathVariable UUID providerId, HttpServletRequest req, HttpServletResponse res) throws IOException {
        try {
            res.sendRedirect(federation.start(providerId, req));
        } catch (ApiException e) {
            res.sendRedirect("/login?error=" + enc(e.getMessage()));
        }
    }

    @GetMapping("/federation/callback")
    public void callback(@RequestParam(required = false) String code, @RequestParam(required = false) String state,
                         @RequestParam(required = false) String error, @RequestParam(name = "error_description", required = false) String description,
                         HttpServletRequest req, HttpServletResponse res) throws IOException {
        if (error != null) {
            res.sendRedirect("/login?error=" + enc("The provider didn't sign you in: " + (description != null ? description : error)));
            return;
        }
        try {
            Federation.Result r = federation.finish(code, state, req);
            List<String> factors = new ArrayList<>(List.of("FEDERATED"));
            if (r.upstreamMfa()) factors.add("UPSTREAM_MFA");
            sessions.clearPending(req);
            SignInFlow.Step step = flow.proceed(r.identity(), factors, req, res);
            res.sendRedirect("DONE".equals(step.next()) ? step.redirect() : "/login");
        } catch (ApiException e) {
            if ("FEDERATION_FAILED".equals(e.code())) {
                log.record(null, "(federated)", null, null, "FEDERATED", Net.clientIp(req), Net.userAgent(req), "FAILURE", e.getMessage().length() > 290 ? e.getMessage().substring(0, 290) : e.getMessage(), null, List.of());
            }
            res.sendRedirect("/login?error=" + enc(e.getMessage()));
        }
    }

    static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }
}
