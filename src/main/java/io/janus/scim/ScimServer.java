package io.janus.scim;

import io.janus.common.ApiException;
import io.janus.common.Audit.Actor;
import io.janus.common.JanusProperties;
import io.janus.identity.Directory;
import io.janus.identity.Directory.Attributes;
import io.janus.identity.Identity;
import io.janus.lifecycle.Lifecycle;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * SCIM 2.0 service provider (RFC 7643/7644) so an upstream directory - Microsoft Entra ID, Okta, an HR
 * system - can create, update and deprovision people and groups in Janus. Every change goes through
 * Lifecycle, so access follows exactly as it would for an HR import or an admin.
 *
 * active=false suspends (Entra's soft delete); DELETE makes the person a leaver.
 * Filters supported: userName eq, externalId eq, id eq, displayName eq (groups).
 */
@RestController
@RequestMapping(value = "/scim/v2", produces = {"application/scim+json", "application/json"})
public class ScimServer {

    static final String USER = "urn:ietf:params:scim:schemas:core:2.0:User";
    static final String GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group";
    static final String ENTERPRISE = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
    static final String LIST = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
    static final String ERROR = "urn:ietf:params:scim:api:messages:2.0:Error";
    static final Pattern FILTER = Pattern.compile("^\\s*(\\w+)\\s+eq\\s+\"((?:[^\"\\\\]|\\\\.)*)\"\\s*$", Pattern.CASE_INSENSITIVE);

    private final Directory directory;
    private final Lifecycle lifecycle;
    private final JdbcClient db;
    private final JsonMapper json;
    private final String base;

    public ScimServer(Directory directory, Lifecycle lifecycle, JdbcClient db, JsonMapper json, JanusProperties props) {
        this.directory = directory;
        this.lifecycle = lifecycle;
        this.db = db;
        this.json = json;
        this.base = props.issuer().replaceAll("/+$", "") + "/scim/v2";
    }

    private static Actor actor() {
        return Actor.of(SecurityContextHolder.getContext().getAuthentication().getName());
    }

    // ------------------------------------------------------------------ discovery
    @GetMapping("/ServiceProviderConfig")
    public JsonNode serviceProviderConfig() {
        ObjectNode n = json.createObjectNode();
        n.putArray("schemas").add("urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig");
        n.putObject("patch").put("supported", true);
        n.putObject("bulk").put("supported", false).put("maxOperations", 0).put("maxPayloadSize", 0);
        n.putObject("filter").put("supported", true).put("maxResults", 200);
        n.putObject("changePassword").put("supported", false);
        n.putObject("sort").put("supported", false);
        n.putObject("etag").put("supported", false);
        ObjectNode auth = n.putArray("authenticationSchemes").addObject();
        auth.put("type", "oauthbearertoken").put("name", "Bearer token").put("description", "A SCIM token created in Janus settings");
        return n;
    }

    @GetMapping("/ResourceTypes")
    public JsonNode resourceTypes() {
        ObjectNode list = listResponse(2, 1);
        ArrayNode r = (ArrayNode) list.get("Resources");
        ObjectNode u = r.addObject();
        u.putArray("schemas").add("urn:ietf:params:scim:schemas:core:2.0:ResourceType");
        u.put("id", "User").put("name", "User").put("endpoint", "/Users").put("schema", USER);
        u.putArray("schemaExtensions").addObject().put("schema", ENTERPRISE).put("required", false);
        ObjectNode g = r.addObject();
        g.putArray("schemas").add("urn:ietf:params:scim:schemas:core:2.0:ResourceType");
        g.put("id", "Group").put("name", "Group").put("endpoint", "/Groups").put("schema", GROUP);
        return list;
    }

    @GetMapping("/Schemas")
    public JsonNode schemas() {
        ObjectNode list = listResponse(3, 1);
        ArrayNode r = (ArrayNode) list.get("Resources");
        for (String s : List.of(USER, GROUP, ENTERPRISE)) r.addObject().put("id", s);
        return list;
    }

    // ------------------------------------------------------------------ users
    @GetMapping("/Users")
    public JsonNode listUsers(@RequestParam(required = false) String filter,
                              @RequestParam(defaultValue = "1") int startIndex, @RequestParam(defaultValue = "100") int count) {
        List<Identity> found;
        if (filter != null && !filter.isBlank()) {
            Matcher m = FILTER.matcher(filter);
            if (!m.matches()) throw new ScimException(400, "invalidFilter", "Supported filters: userName eq, externalId eq, id eq");
            String attr = m.group(1).toLowerCase(Locale.ROOT), value = m.group(2).replace("\\\"", "\"");
            Optional<Identity> one = switch (attr) {
                case "username" -> directory.findByUsername(value);
                case "externalid" -> directory.findByExternalId(value);
                case "id" -> parseId(value).flatMap(directory::find);
                default -> throw new ScimException(400, "invalidFilter", "Filtering on " + m.group(1) + " isn't supported");
            };
            found = one.stream().toList();
            return users(found, found.size(), 1);
        }
        int start = Math.max(1, startIndex), size = Math.max(0, Math.min(count, 200));
        long total = db.sql("SELECT count(*) FROM identities").query(Long.class).single();
        found = db.sql("SELECT " + Identity.COLUMNS + " FROM identities ORDER BY created_at, id LIMIT ? OFFSET ?")
                .params(size, start - 1).query(Identity::map).list();
        return users(found, total, start);
    }

    @GetMapping("/Users/{id}")
    public JsonNode getUser(@PathVariable String id) {
        return user(requireUser(id));
    }

    @PostMapping("/Users")
    @Transactional
    public ResponseEntity<JsonNode> createUser(@RequestBody JsonNode body) {
        String userName = text(body, "userName");
        if (userName == null) throw new ScimException(400, "invalidValue", "userName is required");
        if (directory.findByUsername(userName).isPresent()) throw new ScimException(409, "uniqueness", "userName " + userName + " already exists");
        UserFields f = new UserFields();
        f.read(body);
        Identity created;
        try {
            created = lifecycle.join(f.attributes(userName), "SCIM", actor()).identity();
        } catch (ApiException e) {
            throw new ScimException(400, "invalidValue", e.getMessage());
        }
        if (Boolean.FALSE.equals(f.active)) lifecycle.suspend(created.id(), "Provisioned as inactive", actor());
        Identity i = directory.get(created.id());
        return ResponseEntity.status(HttpStatus.CREATED).header("Location", base + "/Users/" + i.id()).body(user(i));
    }

    @PutMapping("/Users/{id}")
    @Transactional
    public JsonNode replaceUser(@PathVariable String id, @RequestBody JsonNode body) {
        Identity i = requireUser(id);
        UserFields f = new UserFields();
        f.read(body);
        apply(i, f, text(body, "userName"));
        return user(directory.get(i.id()));
    }

    @PatchMapping("/Users/{id}")
    @Transactional
    public JsonNode patchUser(@PathVariable String id, @RequestBody JsonNode body) {
        Identity i = requireUser(id);
        UserFields f = new UserFields();
        String userName = null;
        for (JsonNode op : operations(body)) {
            String kind = op.path("op").asString("").toLowerCase(Locale.ROOT);
            String path = op.hasNonNull("path") ? op.get("path").asString() : null;
            JsonNode value = op.get("value");
            if ("remove".equals(kind)) {
                if (path != null && path.toLowerCase(Locale.ROOT).endsWith(":manager")) f.clearManager = true;
                continue;
            }
            if (!"add".equals(kind) && !"replace".equals(kind)) throw new ScimException(400, "invalidSyntax", "Unknown op " + kind);
            if (path == null) {
                if (value == null || !value.isObject()) throw new ScimException(400, "invalidSyntax", "A patch without a path needs an object value");
                f.read(value);
                if (value.hasNonNull("userName")) userName = value.get("userName").asString();
            } else if ("username".equalsIgnoreCase(path)) {
                userName = scalar(value);
            } else {
                f.readPath(path, value);
            }
        }
        apply(i, f, userName);
        return user(directory.get(i.id()));
    }

    @DeleteMapping("/Users/{id}")
    @Transactional
    public ResponseEntity<Void> deleteUser(@PathVariable String id) {
        Identity i = requireUser(id);
        lifecycle.leave(i.id(), "Deleted by " + actor().name(), actor());
        return ResponseEntity.noContent().build();
    }

    private void apply(Identity i, UserFields f, String userName) {
        Actor actor = actor();
        if ("TERMINATED".equals(i.status())) throw new ScimException(404, null, "User has been deleted");
        UUID manager = null;
        if (f.managerId != null) manager = parseId(f.managerId).flatMap(directory::find).map(Identity::id)
                .orElseThrow(() -> new ScimException(400, "invalidValue", "Manager " + f.managerId + " isn't a Janus user"));
        try {
            lifecycle.update(i.id(), new Attributes(userName, f.displayName, f.givenName, f.familyName, f.employeeNumber, f.department,
                    f.title, f.location, f.employeeType, manager, null, null, f.externalId), actor);
        } catch (ApiException e) {
            throw new ScimException(e.status().value() == 409 ? 409 : 400, e.status().value() == 409 ? "uniqueness" : "invalidValue", e.getMessage());
        }
        if (f.clearManager) directory.clearManager(i.id());
        Identity now = directory.get(i.id());
        if (Boolean.FALSE.equals(f.active) && now.active()) lifecycle.suspend(i.id(), "Disabled by " + actor.name(), actor);
        if (Boolean.TRUE.equals(f.active) && "SUSPENDED".equals(now.status())) lifecycle.resume(i.id(), actor);
        if (Boolean.TRUE.equals(f.active) && "STAGED".equals(now.status())) directory.setStatus(i.id(), "ACTIVE", actor, "Activated by " + actor.name());
    }

    /** Attributes read from a SCIM user, in full (PUT/POST) or by path (PATCH). Null means "not provided". */
    final class UserFields {
        String displayName, givenName, familyName, title, department, employeeNumber, managerId, location, externalId, employeeType;
        Boolean active;
        boolean clearManager;

        void read(JsonNode n) {
            n.properties().forEach(e -> readPath(e.getKey(), e.getValue()));
        }

        void readPath(String rawPath, JsonNode v) {
            String path = rawPath.strip();
            String lower = path.toLowerCase(Locale.ROOT);
            if (lower.startsWith(ENTERPRISE.toLowerCase(Locale.ROOT))) {
                String rest = path.substring(ENTERPRISE.length());
                if (rest.isEmpty()) {
                    if (v != null && v.isObject()) v.properties().forEach(e -> enterprise(e.getKey(), e.getValue()));
                } else {
                    enterprise(rest.substring(1), v);
                }
                return;
            }
            switch (lower) {
                case "active" -> active = bool(v);
                case "displayname" -> displayName = scalar(v);
                case "title" -> title = scalar(v);
                case "externalid" -> externalId = scalar(v);
                case "name" -> {
                    if (v != null && v.isObject()) {
                        if (v.hasNonNull("givenName")) givenName = v.get("givenName").asString();
                        if (v.hasNonNull("familyName")) familyName = v.get("familyName").asString();
                        if (v.hasNonNull("formatted") && displayName == null) displayName = v.get("formatted").asString();
                    }
                }
                case "name.givenname" -> givenName = scalar(v);
                case "name.familyname" -> familyName = scalar(v);
                case "name.formatted" -> { if (displayName == null) displayName = scalar(v); }
                case "usertype" -> {
                    String t = scalar(v);
                    if (t != null && t.equalsIgnoreCase("contractor")) employeeType = "CONTRACTOR";
                    else if (t != null && t.equalsIgnoreCase("employee")) employeeType = "EMPLOYEE";
                }
                case "addresses" -> {
                    if (v != null && v.isArray() && !v.isEmpty() && v.get(0).hasNonNull("locality")) location = v.get(0).get("locality").asString();
                }
                default -> {
                    if (lower.startsWith("addresses[") && lower.endsWith(".locality")) location = scalar(v);
                    // Other attributes (phone numbers, emails, ...) aren't stored by Janus and are accepted and ignored.
                }
            }
        }

        private void enterprise(String attr, JsonNode v) {
            switch (attr.toLowerCase(Locale.ROOT)) {
                case "department" -> department = scalar(v);
                case "employeenumber" -> employeeNumber = scalar(v);
                case "manager" -> {
                    String m = v == null ? null : v.isObject() ? (v.hasNonNull("value") ? v.get("value").asString() : null) : scalar(v);
                    if (m == null || m.isBlank()) clearManager = true; else managerId = m;
                }
                case "manager.value" -> managerId = scalar(v);
                default -> { }
            }
        }

        Attributes attributes(String userName) {
            UUID manager = managerId == null ? null : parseId(managerId).flatMap(directory::find).map(Identity::id).orElse(null);
            return new Attributes(userName, displayName, givenName, familyName, employeeNumber, department, title, location,
                    employeeType, manager, null, null, externalId);
        }
    }

    // ------------------------------------------------------------------ groups
    @GetMapping("/Groups")
    public JsonNode listGroups(@RequestParam(required = false) String filter, @RequestParam(required = false) String excludedAttributes) {
        boolean members = excludedAttributes == null || !excludedAttributes.toLowerCase(Locale.ROOT).contains("members");
        List<Directory.Group> groups = directory.groups();
        if (filter != null && !filter.isBlank()) {
            Matcher m = FILTER.matcher(filter);
            if (!m.matches()) throw new ScimException(400, "invalidFilter", "Supported filters: displayName eq, externalId eq, id eq");
            String attr = m.group(1).toLowerCase(Locale.ROOT), value = m.group(2);
            groups = groups.stream().filter(g -> switch (attr) {
                case "displayname" -> g.name().equalsIgnoreCase(value);
                case "externalid" -> value.equals(g.externalId());
                case "id" -> g.id().toString().equals(value);
                default -> throw new ScimException(400, "invalidFilter", "Filtering groups on " + m.group(1) + " isn't supported");
            }).toList();
        }
        ObjectNode list = listResponse(groups.size(), 1);
        ArrayNode r = (ArrayNode) list.get("Resources");
        groups.forEach(g -> r.add(group(g, members)));
        return list;
    }

    @GetMapping("/Groups/{id}")
    public JsonNode getGroup(@PathVariable String id) {
        return group(requireGroup(id), true);
    }

    @PostMapping("/Groups")
    @Transactional
    public ResponseEntity<JsonNode> createGroup(@RequestBody JsonNode body) {
        String name = text(body, "displayName");
        if (name == null) throw new ScimException(400, "invalidValue", "displayName is required");
        if (directory.groups().stream().anyMatch(g -> g.name().equalsIgnoreCase(name))) {
            throw new ScimException(409, "uniqueness", "A group named " + name + " already exists");
        }
        Directory.Group g = directory.createGroup(name, null, "SCIM", text(body, "externalId"), actor());
        if (body.has("members")) for (JsonNode m : body.get("members")) addMember(g.id(), m.path("value").asString(null));
        return ResponseEntity.status(HttpStatus.CREATED).header("Location", base + "/Groups/" + g.id()).body(group(directory.group(g.id()).orElseThrow(), true));
    }

    @PatchMapping("/Groups/{id}")
    @Transactional
    public ResponseEntity<JsonNode> patchGroup(@PathVariable String id, @RequestBody JsonNode body) {
        Directory.Group g = requireGroup(id);
        for (JsonNode op : operations(body)) {
            String kind = op.path("op").asString("").toLowerCase(Locale.ROOT);
            String path = op.hasNonNull("path") ? op.get("path").asString().strip() : null;
            JsonNode value = op.get("value");
            String lower = path == null ? "" : path.toLowerCase(Locale.ROOT);
            if (path == null && value != null && value.isObject()) {
                if (value.hasNonNull("displayName")) directory.renameGroup(g.id(), value.get("displayName").asString(), actor());
                if (value.has("members")) {
                    if ("replace".equals(kind)) directory.membersOf(g.id()).forEach(mid -> directory.removeMember(g.id(), mid, actor()));
                    for (JsonNode m : value.get("members")) addMember(g.id(), m.path("value").asString(null));
                }
            } else if ("displayname".equals(lower)) {
                directory.renameGroup(g.id(), scalar(value), actor());
            } else if ("members".equals(lower)) {
                if ("remove".equals(kind)) {
                    if (value == null) directory.membersOf(g.id()).forEach(mid -> directory.removeMember(g.id(), mid, actor()));
                    else for (JsonNode m : value) parseId(m.path("value").asString("")).ifPresent(mid -> directory.removeMember(g.id(), mid, actor()));
                } else {
                    if ("replace".equals(kind)) directory.membersOf(g.id()).forEach(mid -> directory.removeMember(g.id(), mid, actor()));
                    if (value != null) for (JsonNode m : value) addMember(g.id(), m.path("value").asString(null));
                }
            } else if (lower.startsWith("members[value eq") && "remove".equals(kind)) {
                Matcher m = Pattern.compile("\"([^\"]+)\"").matcher(path);
                if (m.find()) parseId(m.group(1)).ifPresent(mid -> directory.removeMember(g.id(), mid, actor()));
            } else if (!"externalid".equals(lower)) {
                throw new ScimException(400, "invalidPath", "Unsupported path " + path);
            }
        }
        return ResponseEntity.noContent().build();
    }

    @PutMapping("/Groups/{id}")
    @Transactional
    public JsonNode replaceGroup(@PathVariable String id, @RequestBody JsonNode body) {
        Directory.Group g = requireGroup(id);
        String name = text(body, "displayName");
        if (name != null && !name.equals(g.name())) directory.renameGroup(g.id(), name, actor());
        directory.membersOf(g.id()).forEach(mid -> directory.removeMember(g.id(), mid, actor()));
        if (body.has("members")) for (JsonNode m : body.get("members")) addMember(g.id(), m.path("value").asString(null));
        return group(directory.group(g.id()).orElseThrow(), true);
    }

    @DeleteMapping("/Groups/{id}")
    @Transactional
    public ResponseEntity<Void> deleteGroup(@PathVariable String id) {
        directory.deleteGroup(requireGroup(id).id(), actor());
        return ResponseEntity.noContent().build();
    }

    private void addMember(UUID groupId, String identityId) {
        Identity i = parseId(identityId).flatMap(directory::find)
                .orElseThrow(() -> new ScimException(400, "invalidValue", "Member " + identityId + " isn't a Janus user"));
        directory.addMember(groupId, i.id(), actor());
    }

    // ------------------------------------------------------------------ rendering
    JsonNode user(Identity i) {
        ObjectNode n = json.createObjectNode();
        n.putArray("schemas").add(USER).add(ENTERPRISE);
        n.put("id", i.id().toString());
        if (i.externalId() != null) n.put("externalId", i.externalId());
        n.put("userName", i.username());
        ObjectNode name = n.putObject("name");
        name.put("formatted", i.displayName());
        if (i.givenName() != null) name.put("givenName", i.givenName());
        if (i.familyName() != null) name.put("familyName", i.familyName());
        n.put("displayName", i.displayName());
        if (i.title() != null) n.put("title", i.title());
        n.put("userType", "CONTRACTOR".equals(i.employeeType()) ? "Contractor" : "Employee");
        n.put("active", i.active());
        n.putArray("emails").addObject().put("value", i.username()).put("type", "work").put("primary", true);
        if (i.location() != null) n.putArray("addresses").addObject().put("type", "work").put("locality", i.location());
        ObjectNode ent = n.putObject(ENTERPRISE);
        if (i.employeeId() != null) ent.put("employeeNumber", i.employeeId());
        if (i.department() != null) ent.put("department", i.department());
        if (i.managerId() != null) ent.putObject("manager").put("value", i.managerId().toString());
        ArrayNode groups = n.putArray("groups");
        db.sql("SELECT g.id, g.name FROM groups g JOIN group_members m ON m.group_id = g.id WHERE m.identity_id = ?").param(i.id())
                .query((rs, x) -> groups.addObject().put("value", rs.getString(1)).put("display", rs.getString(2))).list();
        ObjectNode meta = n.putObject("meta");
        meta.put("resourceType", "User").put("created", i.createdAt().toString()).put("location", base + "/Users/" + i.id());
        return n;
    }

    JsonNode group(Directory.Group g, boolean withMembers) {
        ObjectNode n = json.createObjectNode();
        n.putArray("schemas").add(GROUP);
        n.put("id", g.id().toString());
        if (g.externalId() != null) n.put("externalId", g.externalId());
        n.put("displayName", g.name());
        if (withMembers) {
            ArrayNode members = n.putArray("members");
            db.sql("SELECT i.id, i.display_name FROM identities i JOIN group_members m ON m.identity_id = i.id WHERE m.group_id = ? ORDER BY i.display_name")
                    .param(g.id()).query((rs, x) -> members.addObject().put("value", rs.getString(1)).put("display", rs.getString(2))).list();
        }
        n.putObject("meta").put("resourceType", "Group").put("location", base + "/Groups/" + g.id());
        return n;
    }

    private ObjectNode listResponse(long total, int startIndex) {
        ObjectNode n = json.createObjectNode();
        n.putArray("schemas").add(LIST);
        n.put("totalResults", total);
        n.put("startIndex", startIndex);
        n.putArray("Resources");
        return n;
    }

    private JsonNode users(List<Identity> found, long total, int start) {
        ObjectNode list = listResponse(total, start);
        ArrayNode r = (ArrayNode) list.get("Resources");
        found.forEach(i -> r.add(user(i)));
        list.put("itemsPerPage", found.size());
        return list;
    }

    // ------------------------------------------------------------------ helpers
    private Identity requireUser(String id) {
        return parseId(id).flatMap(directory::find).orElseThrow(() -> new ScimException(404, null, "User " + id + " not found"));
    }

    private Directory.Group requireGroup(String id) {
        return parseId(id).flatMap(directory::group).orElseThrow(() -> new ScimException(404, null, "Group " + id + " not found"));
    }

    private static Optional<UUID> parseId(String s) {
        try {
            return s == null ? Optional.empty() : Optional.of(UUID.fromString(s.strip()));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    private static List<JsonNode> operations(JsonNode body) {
        JsonNode ops = body.get("Operations");
        if (ops == null) ops = body.get("operations");
        if (ops == null || !ops.isArray()) throw new ScimException(400, "invalidSyntax", "PATCH needs an Operations array");
        List<JsonNode> out = new ArrayList<>();
        ops.forEach(out::add);
        return out;
    }

    private static String text(JsonNode n, String field) {
        return n.hasNonNull(field) ? n.get(field).asString() : null;
    }

    /** A SCIM value as text. Entra sometimes wraps single values in an array or sends booleans as "True"/"False". */
    static String scalar(JsonNode v) {
        if (v == null || v.isNull()) return null;
        if (v.isArray()) return v.isEmpty() ? null : scalar(v.get(0).has("value") ? v.get(0).get("value") : v.get(0));
        if (v.isObject()) return v.hasNonNull("value") ? v.get("value").asString() : null;
        return v.asString();
    }

    static Boolean bool(JsonNode v) {
        String s = scalar(v);
        if (s == null) return null;
        if (s.equalsIgnoreCase("true")) return true;
        if (s.equalsIgnoreCase("false")) return false;
        throw new ScimException(400, "invalidValue", "active must be true or false");
    }

    @ExceptionHandler(ScimException.class)
    ResponseEntity<JsonNode> scimError(ScimException e) {
        ObjectNode n = json.createObjectNode();
        n.putArray("schemas").add(ERROR);
        n.put("status", String.valueOf(e.status));
        if (e.scimType != null) n.put("scimType", e.scimType);
        n.put("detail", e.getMessage());
        return ResponseEntity.status(e.status).header("Content-Type", "application/scim+json").body(n);
    }

    @ExceptionHandler(ApiException.class)
    ResponseEntity<JsonNode> apiError(ApiException e) {
        return scimError(new ScimException(e.status().value(), null, e.getMessage()));
    }
}
