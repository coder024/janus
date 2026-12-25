package io.janus.oidc;

import io.janus.catalog.Catalog;
import io.janus.common.ApiException;
import io.janus.common.Audit;
import io.janus.common.Audit.Actor;
import io.janus.common.Crypto;
import io.janus.common.JanusProperties;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Registers applications as OIDC clients. Every client uses the authorization code flow with PKCE;
 * confidential clients (a server that can keep a secret) also authenticate with a client secret,
 * which is shown once and stored only as a bcrypt hash.
 */
@Service
public class Clients {

    public record ClientView(String clientId, String type, List<String> redirectUris, List<String> postLogoutRedirectUris,
                             List<String> scopes, String accessTokenTtl, String refreshTokenTtl) {}

    public record Created(ClientView client, String clientSecret) {}

    private final RegisteredClientRepository repository;
    private final Catalog catalog;
    private final PasswordEncoder passwords;
    private final JanusProperties props;
    private final Audit audit;

    public Clients(RegisteredClientRepository repository, Catalog catalog, PasswordEncoder passwords,
                   JanusProperties props, Audit audit) {
        this.repository = repository;
        this.catalog = catalog;
        this.passwords = passwords;
        this.props = props;
        this.audit = audit;
    }

    @Transactional
    public Created register(UUID appId, boolean confidential, List<String> redirectUris, List<String> postLogoutUris, Actor actor) {
        return register(appId, null, confidential, redirectUris, postLogoutUris, actor);
    }

    @Transactional
    public Created register(UUID appId, String fixedClientId, boolean confidential, List<String> redirectUris,
                            List<String> postLogoutUris, Actor actor) {
        var app = catalog.app(appId);
        if (app.clientId() != null) throw ApiException.conflict("ALREADY_REGISTERED", "This application already has an OIDC client");
        validateUris(redirectUris, true);
        validateUris(postLogoutUris == null ? List.of() : postLogoutUris, false);
        String clientId = fixedClientId != null ? fixedClientId : slug(app.name()) + "-" + Crypto.randomToken(6).toLowerCase().replaceAll("[^a-z0-9]", "x");
        String secret = confidential ? "jns_" + Crypto.randomToken(32) : null;
        RegisteredClient.Builder b = RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(clientId)
                .clientName(app.name())
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .scope(OidcScopes.OPENID).scope(OidcScopes.PROFILE).scope(OidcScopes.EMAIL).scope("offline_access")
                .clientSettings(ClientSettings.builder().requireProofKey(true).requireAuthorizationConsent(false).build())
                .tokenSettings(TokenSettings.builder()
                        .accessTokenTimeToLive(props.tokens().accessToken())
                        .refreshTokenTimeToLive(props.tokens().refreshToken())
                        .idTokenSignatureAlgorithm(org.springframework.security.oauth2.jose.jws.SignatureAlgorithm.RS256)
                        .reuseRefreshTokens(false)
                        .build());
        redirectUris.forEach(b::redirectUri);
        if (postLogoutUris != null) postLogoutUris.forEach(b::postLogoutRedirectUri);
        if (confidential) {
            b.clientSecret(passwords.encode(secret)).clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                    .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_POST);
        } else {
            b.clientAuthenticationMethod(ClientAuthenticationMethod.NONE);
        }
        repository.save(b.build());
        catalog.linkClient(appId, clientId);
        audit.record(actor, "client.registered", "application", appId, app.name(),
                Map.of("clientId", clientId, "type", confidential ? "confidential" : "public", "redirectUris", redirectUris));
        return new Created(view(clientId), secret);
    }

    @Transactional
    public String rotateSecret(UUID appId, Actor actor) {
        var app = catalog.app(appId);
        RegisteredClient c = app.clientId() == null ? null : repository.findByClientId(app.clientId());
        if (c == null) throw ApiException.notFound("OIDC client");
        if (c.getClientAuthenticationMethods().contains(ClientAuthenticationMethod.NONE)) {
            throw ApiException.badRequest("PUBLIC_CLIENT", "Public clients don't have a secret");
        }
        String secret = "jns_" + Crypto.randomToken(32);
        repository.save(RegisteredClient.from(c).clientSecret(passwords.encode(secret)).build());
        audit.record(actor, "client.secret_rotated", "application", appId, app.name());
        return secret;
    }

    @Transactional
    public ClientView updateRedirects(UUID appId, List<String> redirectUris, List<String> postLogoutUris, Actor actor) {
        var app = catalog.app(appId);
        RegisteredClient c = app.clientId() == null ? null : repository.findByClientId(app.clientId());
        if (c == null) throw ApiException.notFound("OIDC client");
        validateUris(redirectUris, true);
        validateUris(postLogoutUris == null ? List.of() : postLogoutUris, false);
        repository.save(RegisteredClient.from(c)
                .redirectUris(u -> { u.clear(); u.addAll(redirectUris); })
                .postLogoutRedirectUris(u -> { u.clear(); if (postLogoutUris != null) u.addAll(postLogoutUris); })
                .build());
        audit.record(actor, "client.updated", "application", appId, app.name(), Map.of("redirectUris", redirectUris));
        return view(app.clientId());
    }

    public ClientView view(String clientId) {
        RegisteredClient c = clientId == null ? null : repository.findByClientId(clientId);
        if (c == null) return null;
        boolean pub = c.getClientAuthenticationMethods().contains(ClientAuthenticationMethod.NONE);
        return new ClientView(c.getClientId(), pub ? "public" : "confidential", List.copyOf(c.getRedirectUris()),
                List.copyOf(c.getPostLogoutRedirectUris()), c.getScopes().stream().sorted().toList(),
                c.getTokenSettings().getAccessTokenTimeToLive().toString(), c.getTokenSettings().getRefreshTokenTimeToLive().toString());
    }

    /** Exact-match redirect URIs: https, or http only for localhost (development). No wildcards or fragments. */
    static void validateUris(List<String> uris, boolean required) {
        if (required && (uris == null || uris.isEmpty())) throw ApiException.badRequest("REDIRECT_REQUIRED", "Add at least one redirect URI");
        for (String u : uris) {
            URI uri;
            try {
                uri = URI.create(u);
            } catch (IllegalArgumentException e) {
                throw ApiException.badRequest("INVALID_REDIRECT", "\"" + u + "\" isn't a valid URL");
            }
            boolean localhost = "localhost".equals(uri.getHost()) || "127.0.0.1".equals(uri.getHost());
            if (uri.getScheme() == null || uri.getHost() == null || uri.getFragment() != null || u.contains("*")
                    || !("https".equals(uri.getScheme()) || "http".equals(uri.getScheme()) && localhost)) {
                throw ApiException.badRequest("INVALID_REDIRECT", "\"" + u + "\" must be an exact https URL (http only for localhost), with no wildcard or #fragment");
            }
        }
    }

    static String slug(String name) {
        String s = name.toLowerCase().replaceAll("[^a-z0-9]+", "-").replaceAll("(^-|-$)", "");
        return s.isEmpty() ? "app" : s.length() > 40 ? s.substring(0, 40) : s;
    }
}
