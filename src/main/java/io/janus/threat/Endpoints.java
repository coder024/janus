package io.janus.threat;

import io.janus.common.ApiException;

import java.net.URI;
import java.util.Set;

/** Outbound URLs (SIEM, Shared Signals receivers) must be https, except on this machine or when explicitly allowed. */
final class Endpoints {

    private static final Set<String> LOCAL = Set.of("localhost", "127.0.0.1", "[::1]", "::1");

    private Endpoints() {
    }

    static void check(String url, boolean allowHttp) {
        if (url == null || url.isBlank()) throw ApiException.badRequest("URL_REQUIRED", "Enter the endpoint URL");
        URI u;
        try {
            u = URI.create(url.strip());
        } catch (IllegalArgumentException e) {
            throw ApiException.badRequest("INVALID_URL", "\"" + url + "\" isn't a valid URL");
        }
        if (u.getHost() == null || u.getScheme() == null) throw ApiException.badRequest("INVALID_URL", "\"" + url + "\" isn't a valid URL");
        if (u.getUserInfo() != null) throw ApiException.badRequest("INVALID_URL", "Put credentials in the token field, not the URL");
        String scheme = u.getScheme().toLowerCase();
        if (scheme.equals("https")) return;
        if (scheme.equals("http") && (allowHttp || LOCAL.contains(u.getHost().toLowerCase()))) return;
        throw ApiException.badRequest("HTTPS_REQUIRED", "Use an https:// URL: these events carry personal data and session details");
    }
}
