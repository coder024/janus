package io.janus.auth;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.UUID;

/**
 * Ends a browser session as soon as its identity is suspended, terminated, has its role changed or
 * is signed out everywhere (session_version moves on). Runs on every authenticated request.
 */
public class SessionGuardFilter extends OncePerRequestFilter {

    private final JdbcClient db;

    public SessionGuardFilter(JdbcClient db) {
        this.db = db;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws ServletException, IOException {
        HttpSession session = req.getSession(false);
        UUID id = Sessions.currentIdentityId();
        if (session != null && id != null) {
            Object version = session.getAttribute(Sessions.VERSION);
            boolean valid = db.sql("SELECT status = 'ACTIVE' AND session_version = ? FROM identities WHERE id = ?")
                    .params(version == null ? -1 : (Integer) version, id).query(Boolean.class).optional().orElse(false);
            if (!valid) {
                SecurityContextHolder.clearContext();
                session.invalidate();
            }
        }
        chain.doFilter(req, res);
    }
}
