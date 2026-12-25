package io.janus.auth;

import io.janus.identity.Directory;
import io.janus.scim.ScimTokenFilter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.authentication.preauth.AbstractPreAuthenticatedProcessingFilter;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;

import java.time.Clock;

/**
 * Three filter chains:
 *  1. /scim/v2/**  - systems provisioning into Janus, with SCIM bearer tokens. Stateless, no cookies.
 *  2. OIDC endpoints (/oauth2/**, /.well-known/**, /userinfo, /connect/**) - the authorization server.
 *     Browsers without a session go to /login; signed-in browsers pass through the AuthorizeGuardFilter.
 *  3. Everything else - the console and its /api, with a session cookie and CSRF protection.
 */
@Configuration
public class SecurityConfig {

    @Bean
    PasswordEncoder passwordEncoder() {
        return PasswordEncoderFactories.createDelegatingPasswordEncoder();
    }

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    @Order(0)
    SecurityFilterChain scim(HttpSecurity http, JdbcClient db) throws Exception {
        http.securityMatcher("/scim/v2/**")
                .csrf(c -> c.disable())
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .addFilterBefore(new ScimTokenFilter(db), AbstractPreAuthenticatedProcessingFilter.class)
                .authorizeHttpRequests(a -> a.anyRequest().hasRole("SCIM"))
                .exceptionHandling(e -> e.authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)));
        return http.build();
    }

    @Bean
    @Order(1)
    SecurityFilterChain authorizationServer(HttpSecurity http, SignInService signIn, Directory directory,
                                            Sessions sessions, SignInFlow flow, JdbcClient db,
                                            io.janus.workload.Workloads workloads) throws Exception {
        OAuth2AuthorizationServerConfigurer as = new OAuth2AuthorizationServerConfigurer();
        http.securityMatcher(as.getEndpointsMatcher())
                .with(as, cfg -> cfg.oidc(Customizer.withDefaults())
                        .tokenEndpoint(t -> t.errorResponseHandler(new io.janus.workload.WorkloadTokenErrors(workloads))))
                .authorizeHttpRequests(a -> a.anyRequest().authenticated())
                .addFilterAfter(new SessionGuardFilter(db), SecurityContextHolderFilter.class)
                .addFilterBefore(new AuthorizeGuardFilter(signIn, directory, sessions, flow), AbstractPreAuthenticatedProcessingFilter.class)
                .oauth2ResourceServer(rs -> rs.jwt(Customizer.withDefaults()))
                .exceptionHandling(e -> e.defaultAuthenticationEntryPointFor(
                        new LoginUrlAuthenticationEntryPoint("/login"), new MediaTypeRequestMatcher(MediaType.TEXT_HTML)));
        return http.build();
    }

    /**
     * SAML single sign-on. Service providers POST AuthnRequests cross-site, so there's no CSRF token here; the
     * requests are only honoured from registered providers and answers only go to registered ACS URLs. The
     * auto-submitting response page sets its own Content-Security-Policy that allows posting to the ACS.
     */
    @Bean
    @Order(2)
    SecurityFilterChain samlChain(HttpSecurity http, JdbcClient db) throws Exception {
        http.securityMatcher("/saml2/**")
                .csrf(c -> c.disable())
                .addFilterAfter(new SessionGuardFilter(db), SecurityContextHolderFilter.class)
                .authorizeHttpRequests(a -> a.anyRequest().permitAll())
                .headers(h -> h.frameOptions(f -> f.deny()))
                .logout(l -> l.disable())
                .formLogin(f -> f.disable())
                .httpBasic(b -> b.disable());
        return http.build();
    }

    /**
     * Security events from connected systems. Machine-to-machine: no cookies, no CSRF; the endpoint checks the
     * caller's Janus-issued bearer token and scope itself (see EventIngest).
     */
    @Bean
    @Order(2)
    SecurityFilterChain signalsChain(HttpSecurity http) throws Exception {
        http.securityMatcher("/signals/**")
                .csrf(c -> c.disable())
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(a -> a.anyRequest().permitAll())
                .logout(l -> l.disable())
                .formLogin(f -> f.disable())
                .httpBasic(b -> b.disable());
        return http.build();
    }

    @Bean
    @Order(3)
    SecurityFilterChain console(HttpSecurity http, JdbcClient db) throws Exception {
        http.csrf(c -> c.spa())
                .addFilterAfter(new SessionGuardFilter(db), SecurityContextHolderFilter.class)
                .authorizeHttpRequests(a -> a
                        .requestMatchers("/api/session", "/api/session/**").permitAll()
                        .requestMatchers("/actuator/health", "/actuator/health/**").permitAll()
                        .requestMatchers("/actuator/**").hasRole("ADMIN")
                        .requestMatchers(HttpMethod.GET, "/api/admin/**").hasAnyRole("ADMIN", "AUDITOR")
                        .requestMatchers("/api/admin/**").hasRole("ADMIN")
                        .requestMatchers("/api/**").authenticated()
                        .anyRequest().permitAll())
                .exceptionHandling(e -> e.defaultAuthenticationEntryPointFor(
                        new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED), r -> r.getRequestURI().startsWith("/api/")))
                .headers(h -> h
                        .contentSecurityPolicy(csp -> csp.policyDirectives(
                                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'"))
                        .referrerPolicy(r -> r.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.STRICT_ORIGIN_WHEN_CROSS_ORIGIN)))
                .logout(l -> l.disable())
                .formLogin(f -> f.disable())
                .httpBasic(b -> b.disable());
        return http.build();
    }
}
