package io.janus.auth;

import io.janus.identity.Identity;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.stereotype.Component;

import java.io.Serializable;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * Browser sessions. The principal name is the identity id (the stable "sub" in tokens). Authorities carry
 * the console role and the proven factors (FACTOR_PASSWORD, and FACTOR_TOTP after MFA) with when each was proven. Only standard Spring types go into the Authentication so the
 * authorization server can store it with its default serializer.
 */
@Component
public class Sessions {

    /**
     * Factors a session has proven, stored as FactorGrantedAuthority with the time each was proven (the
     * authorization server reads auth_time from these). PASSWORD, TOTP, WEBAUTHN (a passkey with user
     * verification), FEDERATED (an upstream provider), UPSTREAM_MFA (the provider says it did MFA, and the
     * provider is trusted for that).
     */
    public static final String FACTOR_TOTP = "FACTOR_TOTP";
    public static final List<String> MFA_FACTORS = List.of("TOTP", "WEBAUTHN", "UPSTREAM_MFA");

    public static boolean isMfa(List<String> factors) {
        return factors.stream().anyMatch(MFA_FACTORS::contains);
    }

    public static List<String> factors(Authentication a) {
        if (a == null) return List.of();
        return a.getAuthorities().stream().map(GrantedAuthority::getAuthority).filter(x -> x.startsWith("FACTOR_"))
                .map(x -> x.substring(7)).toList();
    }
    static final String PENDING = "janus.pending";
    static final String VERSION = "janus.sessionVersion";
    static final String AUTH_TIME = "janus.authTime";

    /** A sign-in that has passed the password step but still needs MFA (or MFA enrolment). */
    public record Pending(UUID identityId, String stage, UUID appId, String risk, String enrollSecret, Instant startedAt,
                          ArrayList<String> factors) implements Serializable {
        public Pending withEnrollSecret(String secret) {
            return new Pending(identityId, stage, appId, risk, secret, startedAt, factors);
        }
    }

    private final SecurityContextRepository repository = new HttpSessionSecurityContextRepository();

    public SecurityContextRepository repository() {
        return repository;
    }

    public static UUID currentIdentityId() {
        Authentication a = SecurityContextHolder.getContext().getAuthentication();
        if (a == null || !a.isAuthenticated() || !(a instanceof UsernamePasswordAuthenticationToken)) return null;
        try {
            return UUID.fromString(a.getName());
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    public static boolean hasMfa(Authentication a) {
        return isMfa(factors(a));
    }

    /** Starts (or upgrades) the session for this identity. Changes the session id to prevent fixation. */
    public void signIn(Identity identity, List<String> factors, HttpServletRequest req, HttpServletResponse res) {
        HttpSession existing = req.getSession(false);
        Instant now = Instant.now();
        Instant passwordAt = now;
        Authentication current = SecurityContextHolder.getContext().getAuthentication();
        if (current != null && identity.id().toString().equals(current.getName())) {
            passwordAt = current.getAuthorities().stream().filter(FactorGrantedAuthority.class::isInstance).map(FactorGrantedAuthority.class::cast)
                    .filter(f -> FactorGrantedAuthority.PASSWORD_AUTHORITY.equals(f.getAuthority())).map(FactorGrantedAuthority::getIssuedAt)
                    .findFirst().orElse(now);
        }
        if (existing != null) req.changeSessionId();
        List<GrantedAuthority> authorities = new ArrayList<>();
        authorities.add(new SimpleGrantedAuthority("ROLE_USER"));
        if (!"USER".equals(identity.consoleRole())) authorities.add(new SimpleGrantedAuthority("ROLE_" + identity.consoleRole()));
        for (String f : new java.util.LinkedHashSet<>(factors)) {
            authorities.add(FactorGrantedAuthority.withAuthority("FACTOR_" + f).issuedAt("PASSWORD".equals(f) ? passwordAt : now).build());
        }
        var auth = UsernamePasswordAuthenticationToken.authenticated(identity.id().toString(), null, authorities);
        SecurityContext ctx = SecurityContextHolder.createEmptyContext();
        ctx.setAuthentication(auth);
        SecurityContextHolder.setContext(ctx);
        repository.saveContext(ctx, req, res);
        HttpSession s = req.getSession();
        s.setAttribute(VERSION, identity.sessionVersion());
        s.setAttribute(AUTH_TIME, now);
        s.removeAttribute(PENDING);
    }

    public void signOut(HttpServletRequest req) {
        SecurityContextHolder.clearContext();
        HttpSession s = req.getSession(false);
        if (s != null) s.invalidate();
    }

    public void setPending(HttpServletRequest req, Pending pending) {
        req.getSession().setAttribute(PENDING, pending);
    }

    public Pending pending(HttpServletRequest req) {
        HttpSession s = req.getSession(false);
        if (s == null) return null;
        Pending p = (Pending) s.getAttribute(PENDING);
        if (p != null && p.startedAt().isBefore(Instant.now().minusSeconds(600))) {
            s.removeAttribute(PENDING);
            return null;
        }
        return p;
    }

    public void clearPending(HttpServletRequest req) {
        HttpSession s = req.getSession(false);
        if (s != null) s.removeAttribute(PENDING);
    }
}
