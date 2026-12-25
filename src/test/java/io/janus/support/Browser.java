package io.janus.support;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.net.CookieManager;
import java.net.HttpCookie;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.stream.Collectors;

/** A cookie-keeping HTTP client that behaves like a browser tab: no automatic redirects, CSRF header on writes. */
public class Browser {

    public record Res(int status, String body, HttpResponse<String> raw) {
        public JsonNode json() {
            return JSON.readTree(body);
        }
        public String location() {
            return raw.headers().firstValue("Location").orElse(null);
        }
    }

    static final JsonMapper JSON = JsonMapper.builder().build();
    final String base;
    final CookieManager cookies = new CookieManager();
    final HttpClient http;
    final java.util.Map<String, String> extra = new java.util.LinkedHashMap<>();

    /** Sends this header on every request from now on (e.g. X-Forwarded-For, to sign in from another address). */
    public Browser header(String name, String value) {
        extra.put(name, value);
        return this;
    }

    public Browser(int port) {
        this.base = "http://localhost:" + port;
        this.http = HttpClient.newBuilder().cookieHandler(cookies).followRedirects(HttpClient.Redirect.NEVER).build();
    }

    public Res get(String path, String... headers) {
        HttpRequest.Builder b = HttpRequest.newBuilder(uri(path)).GET();
        if (headers.length > 0) b.headers(headers);
        return send(b);
    }

    public Res getHtml(String path) {
        return get(path, "Accept", "text/html");
    }

    public Res postJson(String path, Object body) {
        return write("POST", path, body);
    }

    public Res write(String method, String path, Object body) {
        ensureCsrf();
        HttpRequest.Builder b = HttpRequest.newBuilder(uri(path)).header("Content-Type", "application/json")
                .method(method, HttpRequest.BodyPublishers.ofString(body == null ? "{}" : JSON.writeValueAsString(body)));
        csrf().ifPresent(t -> b.header("X-XSRF-TOKEN", t));
        return send(b);
    }

    public Res postForm(String path, Map<String, String> form, String... headers) {
        String body = form.entrySet().stream().map(e -> e.getKey() + "=" + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8))
                .collect(Collectors.joining("&"));
        HttpRequest.Builder b = HttpRequest.newBuilder(uri(path)).header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body));
        if (headers.length > 0) b.headers(headers);
        return send(b);
    }

    public void ensureCsrf() {
        if (csrf().isEmpty()) get("/api/session");
    }

    public java.util.Optional<String> csrf() {
        return cookies.getCookieStore().getCookies().stream().filter(c -> c.getName().equals("XSRF-TOKEN")).map(HttpCookie::getValue).findFirst();
    }

    URI uri(String path) {
        return URI.create(path.startsWith("http") ? path : base + path);
    }

    Res send(HttpRequest.Builder b) {
        extra.forEach(b::header);
        try {
            HttpResponse<String> r = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
            return new Res(r.statusCode(), r.body(), r);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
