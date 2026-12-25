package io.janus.oidc;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import io.janus.catalog.Grants;
import io.janus.common.JanusProperties;
import io.janus.identity.Directory;
import io.janus.identity.Identity;
import io.janus.auth.Sessions;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Configuration
public class AuthorizationServerConfig {

    @Bean
    AuthorizationServerSettings authorizationServerSettings(JanusProperties props) {
        return AuthorizationServerSettings.builder().issuer(props.issuer()).build();
    }

    @Bean
    RegisteredClientRepository registeredClientRepository(JdbcTemplate jdbc) {
        return new JdbcRegisteredClientRepository(jdbc);
    }

    @Bean
    OAuth2AuthorizationService authorizationService(JdbcTemplate jdbc, RegisteredClientRepository clients) {
        return new JdbcOAuth2AuthorizationService(jdbc, clients);
    }

    /** Published keys: the JWKS endpoint serves ACTIVE and PREVIOUS so tokens survive a rotation. */
    @Bean
    JWKSource<SecurityContext> jwkSource(SigningKeys keys) {
        return (selector, ctx) -> selector.select(new JWKSet(SigningKeys.asJwks(keys.published())));
    }

    /** Only the ACTIVE key signs, so the encoder never has to choose between two keys. */
    @Bean
    JwtEncoder jwtEncoder(SigningKeys keys) {
        return new NimbusJwtEncoder((selector, ctx) -> selector.select(new JWKSet(keys.active())));
    }

    @Bean
    JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource) {
        return NimbusJwtDecoder.withJwkSource(jwkSource).build();
    }

    /**
     * Claims every app receives. "sub" is the identity id, which never changes. "roles" are the identity's
     * entitlement values in the requesting app only, so one app never learns another app's roles.
     */
    @Bean
    OAuth2TokenCustomizer<JwtEncodingContext> tokenCustomizer(Directory directory, Grants grants, io.janus.workload.WorkloadTokens workloadTokens) {
        return ctx -> {
            // Service accounts and AI agents get their own token rules (least privilege, delegation, audit).
            if (workloadTokens.customize(ctx)) return;
            if (AuthorizationGrantType.CLIENT_CREDENTIALS.equals(ctx.getAuthorizationGrantType())) return;
            UUID id;
            try {
                id = UUID.fromString(ctx.getPrincipal().getName());
            } catch (IllegalArgumentException e) {
                return;
            }
            Optional<Identity> found = directory.find(id);
            if (found.isEmpty()) return;
            Identity i = found.get();
            String clientId = ctx.getRegisteredClient().getClientId();
            List<String> roles = grants.roleValues(i.id(), clientId);
            boolean idToken = OidcParameterNames.ID_TOKEN.equals(ctx.getTokenType().getValue());
            boolean accessToken = OAuth2TokenType.ACCESS_TOKEN.equals(ctx.getTokenType());
            if (idToken || accessToken) {
                ctx.getClaims().claim("roles", roles);
                ctx.getClaims().claim("groups", directory.groupNamesOf(i.id()));
                ctx.getClaims().claim("email", i.username());
                ctx.getClaims().claim("preferred_username", i.username());
                ctx.getClaims().claim("name", i.displayName());
                // RFC 8176 values: pwd password, hwk proof of a hardware-bound key (passkey), fed federated, otp one-time code.
                List<String> factors = Sessions.factors(ctx.getPrincipal());
                List<String> amr = new ArrayList<>();
                if (factors.contains("PASSWORD")) amr.add("pwd");
                if (factors.contains("WEBAUTHN")) amr.add("hwk");
                if (factors.contains("FEDERATED")) amr.add("fed");
                if (factors.contains("TOTP")) amr.add("otp");
                if (Sessions.isMfa(factors)) amr.add("mfa");
                ctx.getClaims().claim("amr", amr);
            }
            if (idToken) {
                if (i.givenName() != null) ctx.getClaims().claim("given_name", i.givenName());
                if (i.familyName() != null) ctx.getClaims().claim("family_name", i.familyName());
                if (i.department() != null) ctx.getClaims().claim("department", i.department());
                if (i.title() != null) ctx.getClaims().claim("job_title", i.title());
            }
            if (accessToken) grants.markUsed(i.id(), clientId);
        };
    }
}
