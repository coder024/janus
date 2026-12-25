package io.janus.scim;

import io.janus.common.Crypto;
import io.janus.identity.Identity;
import io.janus.support.IntegrationTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/** Inbound SCIM, with payloads shaped like the ones Microsoft Entra ID sends (including its quirks). */
class ScimServerIT extends IntegrationTest {

    static final JsonMapper JSON = JsonMapper.builder().build();
    final HttpClient http = HttpClient.newHttpClient();
    String token;

    record Res(int status, JsonNode body) {}

    @BeforeEach
    void token() {
        token = "ghscim_" + Crypto.randomToken(24);
        db.sql("INSERT INTO scim_tokens (id, name, token_hash, prefix) VALUES (?, ?, ?, ?)")
                .params(UUID.randomUUID(), "Entra test", Crypto.sha256Hex(token), token.substring(0, 12)).update();
    }

    Res call(String method, String path, String body, String bearer) {
        try {
            HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/scim/v2" + path))
                    .header("Content-Type", "application/scim+json")
                    .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
            if (bearer != null) b.header("Authorization", "Bearer " + bearer);
            HttpResponse<String> r = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
            return new Res(r.statusCode(), r.body().isBlank() ? null : JSON.readTree(r.body()));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    Res call(String method, String path, String body) {
        return call(method, path, body, token);
    }

    String createUser(String userName) {
        Res r = call("POST", "/Users", """
                {"schemas":["urn:ietf:params:scim:schemas:core:2.0:User","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
                 "externalId":"%s","userName":"%s","active":true,"displayName":"Neha Rao",
                 "emails":[{"primary":true,"type":"work","value":"%s"}],
                 "name":{"formatted":"Neha Rao","familyName":"Rao","givenName":"Neha"},
                 "title":"Analyst",
                 "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"employeeNumber":"%s","department":"Finance"}}
                """.formatted(UUID.randomUUID(), userName, userName, unique("E")));
        assertThat(r.status()).as(String.valueOf(r.body())).isEqualTo(201);
        return r.body().get("id").asString();
    }

    @Test
    void rejectsMissingOrRevokedTokens() {
        assertThat(call("GET", "/Users", null, null).status()).isEqualTo(401);
        assertThat(call("GET", "/Users", null, "ghscim_wrong").status()).isEqualTo(401);
        db.sql("UPDATE scim_tokens SET revoked_at = now() WHERE token_hash = ?").param(Crypto.sha256Hex(token)).update();
        assertThat(call("GET", "/Users", null).status()).isEqualTo(401);
    }

    @Test
    void entraCreatesFindsAndUpdatesAUser() {
        String userName = unique("neha") + "@contoso.example";
        // Entra checks first whether the user exists.
        Res before = call("GET", "/Users?filter=" + URLEncoder.encode("userName eq \"" + userName + "\"", StandardCharsets.UTF_8), null);
        assertThat(before.body().get("totalResults").asInt()).isZero();

        String id = createUser(userName);
        Identity i = directory.get(UUID.fromString(id));
        assertThat(i.source()).isEqualTo("SCIM");
        assertThat(i.department()).isEqualTo("Finance");
        assertThat(i.active()).isTrue();

        Res found = call("GET", "/Users?filter=" + URLEncoder.encode("userName eq \"" + userName + "\"", StandardCharsets.UTF_8), null);
        assertThat(found.body().get("Resources").get(0).get("id").asString()).isEqualTo(id);

        // Entra's PATCH: capitalised op, enterprise attributes by full path, values as strings.
        Res patched = call("PATCH", "/Users/" + id, """
                {"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[
                  {"op":"Replace","path":"title","value":"Senior Analyst"},
                  {"op":"Replace","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department","value":"Treasury"},
                  {"op":"Add","path":"addresses[type eq \\"work\\"].locality","value":"Mumbai"}]}
                """);
        assertThat(patched.status()).as(String.valueOf(patched.body())).isEqualTo(200);
        Identity after = directory.get(i.id());
        assertThat(after.title()).isEqualTo("Senior Analyst");
        assertThat(after.department()).isEqualTo("Treasury");
        assertThat(after.location()).isEqualTo("Mumbai");
        assertThat(call("POST", "/Users", "{\"userName\":\"" + userName + "\"}").status()).isEqualTo(409);
    }

    @Test
    void disablingSuspendsAndDeletingOffboards() {
        String id = createUser(unique("off") + "@contoso.example");
        Res disabled = call("PATCH", "/Users/" + id, """
                {"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Replace","path":"active","value":"False"}]}
                """);
        assertThat(disabled.body().get("active").asBoolean()).isFalse();
        assertThat(directory.get(UUID.fromString(id)).status()).isEqualTo("SUSPENDED");

        call("PATCH", "/Users/" + id, """
                {"Operations":[{"op":"replace","value":{"active":true}}]}
                """);
        assertThat(directory.get(UUID.fromString(id)).status()).isEqualTo("ACTIVE");

        assertThat(call("DELETE", "/Users/" + id, null).status()).isEqualTo(204);
        assertThat(directory.get(UUID.fromString(id)).status()).isEqualTo("TERMINATED");
    }

    @Test
    void managerReferencesAndGroupMembership() {
        String manager = createUser(unique("mgr") + "@contoso.example");
        String report = createUser(unique("rep") + "@contoso.example");
        call("PATCH", "/Users/" + report, """
                {"Operations":[{"op":"Add","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager","value":"%s"}]}
                """.formatted(manager));
        assertThat(directory.get(UUID.fromString(report)).managerId()).isEqualTo(UUID.fromString(manager));

        String name = unique("Finance approvers");
        Res g = call("POST", "/Groups", "{\"displayName\":\"" + name + "\",\"members\":[]}");
        assertThat(g.status()).isEqualTo(201);
        String gid = g.body().get("id").asString();
        call("PATCH", "/Groups/" + gid, """
                {"Operations":[{"op":"Add","path":"members","value":[{"value":"%s"},{"value":"%s"}]}]}
                """.formatted(manager, report));
        assertThat(directory.membersOf(UUID.fromString(gid))).hasSize(2);
        call("PATCH", "/Groups/" + gid, """
                {"Operations":[{"op":"Remove","path":"members[value eq \\"%s\\"]"}]}
                """.formatted(report));
        assertThat(directory.membersOf(UUID.fromString(gid))).containsExactly(UUID.fromString(manager));
        Res byName = call("GET", "/Groups?excludedAttributes=members&filter=" + URLEncoder.encode("displayName eq \"" + name + "\"", StandardCharsets.UTF_8), null);
        assertThat(byName.body().get("totalResults").asInt()).isEqualTo(1);
        assertThat(byName.body().get("Resources").get(0).has("members")).isFalse();
    }

    @Test
    void errorsUseTheScimErrorFormat() {
        Res r = call("GET", "/Users?filter=" + URLEncoder.encode("title co \"x\"", StandardCharsets.UTF_8), null);
        assertThat(r.status()).isEqualTo(400);
        assertThat(r.body().get("scimType").asString()).isEqualTo("invalidFilter");
        assertThat(call("GET", "/Users/" + UUID.randomUUID(), null).status()).isEqualTo(404);
        assertThat(call("GET", "/ServiceProviderConfig", null).body().get("patch").get("supported").asBoolean()).isTrue();
    }
}
