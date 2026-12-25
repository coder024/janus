package io.janus.scim;

import io.janus.common.Crypto;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;

/** Authenticates SCIM clients by bearer token. Tokens are stored as SHA-256 hashes; the principal is "scim:<token name>". */
public class ScimTokenFilter extends OncePerRequestFilter {

    private final JdbcClient db;

    public ScimTokenFilter(JdbcClient db) {
        this.db = db;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws ServletException, IOException {
        String header = req.getHeader("Authorization");
        if (header != null && header.regionMatches(true, 0, "Bearer ", 0, 7)) {
            String token = header.substring(7).strip();
            db.sql("UPDATE scim_tokens SET last_used_at = now() WHERE token_hash = ? AND revoked_at IS NULL RETURNING name")
                    .param(Crypto.sha256Hex(token)).query(String.class).optional()
                    .ifPresent(name -> SecurityContextHolder.getContext().setAuthentication(
                            UsernamePasswordAuthenticationToken.authenticated("scim:" + name, null, List.of(new SimpleGrantedAuthority("ROLE_SCIM")))));
        }
        try {
            chain.doFilter(req, res);
        } finally {
            SecurityContextHolder.clearContext();
        }
    }
}
