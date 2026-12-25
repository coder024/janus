package io.janus.workload;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.web.authentication.OAuth2ErrorAuthenticationFailureHandler;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;

/**
 * The token endpoint refuses scopes a client isn't registered for before Janus's own rules run. For workloads
 * that refusal is still worth recording: an agent asking again and again for permissions it doesn't have is
 * a detection signal (see Detections, workload_scope_probing). Then answers as usual.
 */
public class WorkloadTokenErrors implements AuthenticationFailureHandler {

    private final Workloads workloads;
    private final AuthenticationFailureHandler delegate = new OAuth2ErrorAuthenticationFailureHandler();

    public WorkloadTokenErrors(Workloads workloads) {
        this.workloads = workloads;
    }

    @Override
    public void onAuthenticationFailure(HttpServletRequest req, HttpServletResponse res, AuthenticationException e) throws IOException, ServletException {
        try {
            if (e instanceof OAuth2AuthenticationException oe && OAuth2ErrorCodes.INVALID_SCOPE.equals(oe.getError().getErrorCode())
                    && oe.getError().getDescription() == null) {
                // The client authenticated already (else this would be invalid_client); the context is cleared by now.
                workloads.byClientId(clientId(req)).ifPresent(w -> {
                    String scope = req.getParameter("scope");
                    List<String> asked = scope == null ? List.of() : Arrays.stream(scope.split(" ")).filter(s -> !s.isBlank()).sorted().toList();
                    List<String> missing = workloads.notGranted(w.id(), asked);
                    String grant = String.valueOf(req.getParameter("grant_type")).contains("token-exchange") ? "TOKEN_EXCHANGE" : "CLIENT_CREDENTIALS";
                    String reason = "Not granted: " + String.join(", ", missing.isEmpty() ? asked : missing);
                    workloads.recordToken(w, grant, null, asked, false, reason.length() > 290 ? reason.substring(0, 290) : reason,
                            io.janus.common.Net.clientIp(req));
                });
            }
        } catch (RuntimeException ignored) {
            // Recording is best effort; the caller still gets the right error.
        }
        delegate.onAuthenticationFailure(req, res, e);
    }

    static String clientId(HttpServletRequest req) {
        String h = req.getHeader("Authorization");
        if (h != null && h.regionMatches(true, 0, "Basic ", 0, 6)) {
            String decoded = new String(java.util.Base64.getDecoder().decode(h.substring(6).strip()), java.nio.charset.StandardCharsets.UTF_8);
            int colon = decoded.indexOf(':');
            if (colon > 0) return java.net.URLDecoder.decode(decoded.substring(0, colon), java.nio.charset.StandardCharsets.UTF_8);
        }
        return req.getParameter("client_id") == null ? "" : req.getParameter("client_id");
    }
}
