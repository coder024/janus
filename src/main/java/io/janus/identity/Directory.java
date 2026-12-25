package io.janus.identity;

import io.janus.common.ApiException;
import io.janus.common.Audit;
import io.janus.common.Audit.Actor;
import io.janus.common.Crypto;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

/** Reads and writes identities and groups. Lifecycle decisions (what access follows) live in lifecycle/. */
@Service
public class Directory {

    private static final Pattern EMAIL = Pattern.compile("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$");
    public static final Duration ACTIVATION_TTL = Duration.ofDays(7);
    public static final Duration RESET_TTL = Duration.ofHours(1);

    private final JdbcClient db;
    private final Audit audit;
    private final PasswordEncoder passwords;
    private final io.janus.threat.Signals signals;

    public Directory(JdbcClient db, Audit audit, PasswordEncoder passwords, io.janus.threat.Signals signals) {
        this.db = db;
        this.audit = audit;
        this.passwords = passwords;
        this.signals = signals;
    }

    /** Attributes for creating or updating an identity. Null fields are left unchanged on update. */
    public record Attributes(String username, String displayName, String givenName, String familyName,
                             String employeeId, String department, String title, String location,
                             String employeeType, UUID managerId, LocalDate startDate, LocalDate endDate,
                             String externalId) {}

    public Optional<Identity> find(UUID id) {
        return db.sql("SELECT " + Identity.COLUMNS + " FROM identities WHERE id = ?").param(id).query(Identity::map).optional();
    }

    public Identity get(UUID id) {
        return find(id).orElseThrow(() -> ApiException.notFound("Identity"));
    }

    public Optional<Identity> findByUsername(String username) {
        if (username == null) return Optional.empty();
        return db.sql("SELECT " + Identity.COLUMNS + " FROM identities WHERE lower(username) = lower(?)")
                .param(username.strip()).query(Identity::map).optional();
    }

    public Optional<Identity> findByEmployeeId(String employeeId) {
        return db.sql("SELECT " + Identity.COLUMNS + " FROM identities WHERE employee_id = ?")
                .param(employeeId).query(Identity::map).optional();
    }

    public Optional<Identity> findByExternalId(String externalId) {
        return db.sql("SELECT " + Identity.COLUMNS + " FROM identities WHERE external_id = ?")
                .param(externalId).query(Identity::map).optional();
    }

    public List<Identity> directReports(UUID managerId) {
        return db.sql("SELECT " + Identity.COLUMNS + " FROM identities WHERE manager_id = ? AND status <> 'TERMINATED' ORDER BY display_name")
                .param(managerId).query(Identity::map).list();
    }

    @Transactional
    public Identity create(Attributes a, String status, String source, Actor actor) {
        String username = requireEmail(a.username());
        if (findByUsername(username).isPresent()) {
            throw ApiException.conflict("USERNAME_TAKEN", "An identity with username " + username + " already exists");
        }
        if (a.managerId() != null) get(a.managerId());
        UUID id = UUID.randomUUID();
        String display = a.displayName() != null && !a.displayName().isBlank() ? a.displayName().strip()
                : String.join(" ", Objects.toString(a.givenName(), ""), Objects.toString(a.familyName(), "")).strip();
        if (display.isBlank()) display = username;
        db.sql("""
                INSERT INTO identities (id, username, display_name, given_name, family_name, employee_id, department, title,
                                        location, employee_type, manager_id, status, source, external_id, start_date, end_date)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """)
                .params(id, username, display, blankToNull(a.givenName()), blankToNull(a.familyName()), blankToNull(a.employeeId()),
                        blankToNull(a.department()), blankToNull(a.title()), blankToNull(a.location()),
                        a.employeeType() == null ? "EMPLOYEE" : a.employeeType(), a.managerId(), status, source,
                        blankToNull(a.externalId()), a.startDate(), a.endDate())
                .update();
        audit.record(actor, "identity.created", "identity", id, username, Map.of("status", status, "source", source));
        return get(id);
    }

    /** Applies the non-null attributes. Returns the names of attributes that actually changed. */
    @Transactional
    public Map<String, Object[]> update(UUID id, Attributes a, Actor actor) {
        Identity before = get(id);
        Map<String, Object[]> changed = new LinkedHashMap<>();
        diff(changed, "username", before.username(), a.username() == null ? null : requireEmail(a.username()));
        diff(changed, "displayName", before.displayName(), a.displayName());
        diff(changed, "givenName", before.givenName(), a.givenName());
        diff(changed, "familyName", before.familyName(), a.familyName());
        diff(changed, "employeeId", before.employeeId(), a.employeeId());
        diff(changed, "department", before.department(), a.department());
        diff(changed, "title", before.title(), a.title());
        diff(changed, "location", before.location(), a.location());
        diff(changed, "employeeType", before.employeeType(), a.employeeType());
        diff(changed, "managerId", before.managerId(), a.managerId());
        diff(changed, "startDate", before.startDate(), a.startDate());
        diff(changed, "endDate", before.endDate(), a.endDate());
        diff(changed, "externalId", before.externalId(), a.externalId());
        if (changed.isEmpty()) return changed;
        if (a.managerId() != null && changed.containsKey("managerId")) {
            if (a.managerId().equals(id)) throw ApiException.badRequest("INVALID_MANAGER", "Someone can't be their own manager");
            get(a.managerId());
        }
        if (changed.containsKey("username") && findByUsername(a.username()).filter(o -> !o.id().equals(id)).isPresent()) {
            throw ApiException.conflict("USERNAME_TAKEN", "An identity with username " + a.username() + " already exists");
        }
        db.sql("""
                UPDATE identities SET
                  username = coalesce(?, username), display_name = coalesce(?, display_name),
                  given_name = coalesce(?, given_name), family_name = coalesce(?, family_name),
                  employee_id = coalesce(?, employee_id), department = coalesce(?, department), title = coalesce(?, title),
                  location = coalesce(?, location), employee_type = coalesce(?, employee_type), manager_id = coalesce(?, manager_id),
                  start_date = coalesce(?, start_date), end_date = coalesce(?, end_date), external_id = coalesce(?, external_id),
                  updated_at = now()
                WHERE id = ?
                """)
                .params(a.username() == null ? null : requireEmail(a.username()), blankToNull(a.displayName()), blankToNull(a.givenName()),
                        blankToNull(a.familyName()), blankToNull(a.employeeId()), blankToNull(a.department()), blankToNull(a.title()),
                        blankToNull(a.location()), a.employeeType(), a.managerId(), a.startDate(), a.endDate(), blankToNull(a.externalId()), id)
                .update();
        Map<String, Object> details = new LinkedHashMap<>();
        changed.forEach((k, v) -> details.put(k, Map.of("from", String.valueOf(v[0]), "to", String.valueOf(v[1]))));
        audit.record(actor, "identity.updated", "identity", id, before.username(), details);
        return changed;
    }

    public void clearManager(UUID id) {
        db.sql("UPDATE identities SET manager_id = NULL, updated_at = now() WHERE id = ?").param(id).update();
    }

    @Transactional
    public void setStatus(UUID id, String status, Actor actor, String reason) {
        Identity before = get(id);
        if (before.status().equals(status)) return;
        db.sql("UPDATE identities SET status = ?, updated_at = now() WHERE id = ?").params(status, id).update();
        String why = "Account " + status.toLowerCase() + (reason == null || reason.isBlank() ? "" : ": " + reason);
        if (!"ACTIVE".equals(status)) {
            endSessions(id, why);
            signals.accountDisabled(before.username(), why);
        } else if (!"ACTIVE".equals(before.status())) {
            signals.accountEnabled(before.username());
        }
        audit.record(actor, "identity.status_changed", "identity", id, before.username(),
                Map.of("from", before.status(), "to", status, "reason", reason == null ? "" : reason));
    }

    @Transactional
    public void setConsoleRole(UUID id, String role, Actor actor) {
        Identity before = get(id);
        if (!List.of("USER", "AUDITOR", "ADMIN").contains(role)) throw ApiException.badRequest("INVALID_ROLE", "Unknown console role");
        if (before.consoleRole().equals(role)) return;
        if ("ADMIN".equals(before.consoleRole()) && !"ADMIN".equals(role) && adminCount() <= 1) {
            throw ApiException.conflict("LAST_ADMIN", "Janus needs at least one active administrator");
        }
        db.sql("UPDATE identities SET console_role = ?, updated_at = now() WHERE id = ?").params(role, id).update();
        endSessions(id, "Janus console role changed");
        audit.record(actor, "identity.console_role_changed", "identity", id, before.username(), Map.of("from", before.consoleRole(), "to", role));
    }

    public long adminCount() {
        return db.sql("SELECT count(*) FROM identities WHERE console_role = 'ADMIN' AND status = 'ACTIVE'").query(Long.class).single();
    }

    @Transactional
    public void signOutEverywhere(UUID id, Actor actor) {
        Identity i = get(id);
        endSessions(id, "Signed out everywhere by " + actor.name());
        audit.record(actor, "identity.signed_out_everywhere", "identity", id, i.username());
    }

    /** Ends every browser session of this identity at its next request, and revokes all OAuth tokens. */
    public void endSessions(UUID id) {
        endSessions(id, "Sessions ended by Janus");
    }

    /** Also tells connected apps (Shared Signals: CAEP session-revoked), so they end their own sessions too. */
    public void endSessions(UUID id, String reason) {
        db.sql("UPDATE identities SET session_version = session_version + 1 WHERE id = ?").param(id).update();
        db.sql("DELETE FROM oauth2_authorization WHERE principal_name = ?").param(id.toString()).update();
        find(id).ifPresent(i -> signals.sessionRevoked(i.username(), reason));
    }

    // ------------------------------------------------------------------ passwords and one-time links
    public static final int MIN_PASSWORD = 12;

    public static void checkPasswordStrength(String password, String username) {
        if (password == null || password.length() < MIN_PASSWORD) {
            throw ApiException.badRequest("WEAK_PASSWORD", "Use at least " + MIN_PASSWORD + " characters");
        }
        if (password.length() > 128) throw ApiException.badRequest("WEAK_PASSWORD", "Use at most 128 characters");
        String local = username == null ? "" : username.split("@")[0].toLowerCase();
        if (!local.isBlank() && local.length() >= 4 && password.toLowerCase().contains(local)) {
            throw ApiException.badRequest("WEAK_PASSWORD", "Don't include your username in your password");
        }
        if (password.chars().distinct().count() < 5) {
            throw ApiException.badRequest("WEAK_PASSWORD", "Use a less repetitive password");
        }
    }

    @Transactional
    public void setPassword(UUID id, String password, Actor actor) {
        Identity identity = get(id);
        checkPasswordStrength(password, identity.username());
        db.sql("UPDATE identities SET password_hash = ?, updated_at = now() WHERE id = ?").params(passwords.encode(password), id).update();
        audit.record(actor, "identity.password_set", "identity", id, identity.username());
    }

    public boolean checkPassword(UUID id, String password) {
        String hash = db.sql("SELECT password_hash FROM identities WHERE id = ?").param(id).query(String.class).optional().orElse(null);
        return hash != null && password != null && passwords.matches(password, hash);
    }

    /** Creates a one-time link token. Returns the raw token; only its hash is stored. */
    @Transactional
    public String issueToken(UUID id, String purpose, Duration ttl) {
        db.sql("UPDATE identity_tokens SET used_at = now() WHERE identity_id = ? AND purpose = ? AND used_at IS NULL")
                .params(id, purpose).update();
        String token = Crypto.randomToken(32);
        db.sql("INSERT INTO identity_tokens (token_hash, identity_id, purpose, expires_at) VALUES (?, ?, ?, ?)")
                .params(Crypto.sha256Hex(token), id, purpose, java.sql.Timestamp.from(Instant.now().plus(ttl))).update();
        return token;
    }

    /** Consumes a one-time link. Returns the identity it belongs to, or empty if invalid, used or expired. */
    @Transactional
    public Optional<UUID> consumeToken(String token, String purpose) {
        if (token == null || token.isBlank()) return Optional.empty();
        return db.sql("""
                UPDATE identity_tokens SET used_at = now()
                 WHERE token_hash = ? AND purpose = ? AND used_at IS NULL AND expires_at > now()
                RETURNING identity_id
                """).params(Crypto.sha256Hex(token), purpose).query(UUID.class).optional();
    }

    public Optional<UUID> peekToken(String token, String purpose) {
        if (token == null || token.isBlank()) return Optional.empty();
        return db.sql("SELECT identity_id FROM identity_tokens WHERE token_hash = ? AND purpose = ? AND used_at IS NULL AND expires_at > now()")
                .params(Crypto.sha256Hex(token), purpose).query(UUID.class).optional();
    }

    // ------------------------------------------------------------------ groups
    public record Group(UUID id, String name, String description, String source, String externalId, int members) {}

    public List<Group> groups() {
        return db.sql("""
                SELECT g.id, g.name, g.description, g.source, g.external_id, count(m.identity_id)::int AS members
                  FROM groups g LEFT JOIN group_members m ON m.group_id = g.id
                 GROUP BY g.id ORDER BY lower(g.name)
                """).query((rs, i) -> new Group(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3),
                rs.getString(4), rs.getString(5), rs.getInt(6))).list();
    }

    public Optional<Group> group(UUID id) {
        return groups().stream().filter(g -> g.id().equals(id)).findFirst();
    }

    @Transactional
    public Group createGroup(String name, String description, String source, String externalId, Actor actor) {
        if (name == null || name.isBlank()) throw ApiException.badRequest("NAME_REQUIRED", "A group needs a name");
        UUID id = UUID.randomUUID();
        db.sql("INSERT INTO groups (id, name, description, source, external_id) VALUES (?, ?, ?, ?, ?)")
                .params(id, name.strip(), blankToNull(description), source, blankToNull(externalId)).update();
        audit.record(actor, "group.created", "group", id, name);
        return group(id).orElseThrow();
    }

    @Transactional
    public void renameGroup(UUID id, String name, Actor actor) {
        db.sql("UPDATE groups SET name = ? WHERE id = ?").params(name.strip(), id).update();
        audit.record(actor, "group.renamed", "group", id, name);
    }

    @Transactional
    public void deleteGroup(UUID id, Actor actor) {
        Group g = group(id).orElseThrow(() -> ApiException.notFound("Group"));
        db.sql("DELETE FROM groups WHERE id = ?").param(id).update();
        audit.record(actor, "group.deleted", "group", id, g.name());
    }

    @Transactional
    public boolean addMember(UUID groupId, UUID identityId, Actor actor) {
        int n = db.sql("INSERT INTO group_members (group_id, identity_id) VALUES (?, ?) ON CONFLICT DO NOTHING")
                .params(groupId, identityId).update();
        if (n > 0) audit.record(actor, "group.member_added", "group", groupId, null, Map.of("identityId", identityId.toString()));
        return n > 0;
    }

    @Transactional
    public boolean removeMember(UUID groupId, UUID identityId, Actor actor) {
        int n = db.sql("DELETE FROM group_members WHERE group_id = ? AND identity_id = ?").params(groupId, identityId).update();
        if (n > 0) audit.record(actor, "group.member_removed", "group", groupId, null, Map.of("identityId", identityId.toString()));
        return n > 0;
    }

    public List<String> groupNamesOf(UUID identityId) {
        return db.sql("SELECT g.name FROM groups g JOIN group_members m ON m.group_id = g.id WHERE m.identity_id = ? ORDER BY g.name")
                .param(identityId).query(String.class).list();
    }

    public List<UUID> groupIdsOf(UUID identityId) {
        return db.sql("SELECT group_id FROM group_members WHERE identity_id = ?").param(identityId).query(UUID.class).list();
    }

    public List<UUID> membersOf(UUID groupId) {
        return db.sql("SELECT identity_id FROM group_members WHERE group_id = ?").param(groupId).query(UUID.class).list();
    }

    // ------------------------------------------------------------------ helpers
    static String requireEmail(String username) {
        if (username == null || !EMAIL.matcher(username.strip()).matches() || username.length() > 254) {
            throw ApiException.badRequest("INVALID_USERNAME", "Username must be an email address");
        }
        return username.strip().toLowerCase();
    }

    private static void diff(Map<String, Object[]> out, String name, Object before, Object after) {
        if (after == null) return;
        if (after instanceof String s && s.isBlank()) return;
        Object norm = after instanceof String s ? s.strip() : after;
        if (!Objects.equals(before, norm)) out.put(name, new Object[]{before, norm});
    }

    static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s.strip();
    }
}
