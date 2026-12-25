package io.janus.identity;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.LocalDate;
import java.util.UUID;

public record Identity(
        UUID id, String username, String displayName, String givenName, String familyName,
        String employeeId, String department, String title, String location, String employeeType,
        UUID managerId, String status, String source, String externalId, String consoleRole,
        boolean hasPassword, boolean mfaEnrolled, int sessionVersion,
        LocalDate startDate, LocalDate endDate, Instant lastLoginAt, Instant createdAt) {

    public static final String COLUMNS = """
            id, username, display_name, given_name, family_name, employee_id, department, title, location,
            employee_type, manager_id, status, source, external_id, console_role,
            password_hash IS NOT NULL AS has_password, mfa_secret IS NOT NULL AS mfa_enrolled, session_version,
            start_date, end_date, last_login_at, created_at""";

    public static Identity map(ResultSet rs, int i) throws SQLException {
        return new Identity(
                rs.getObject("id", UUID.class), rs.getString("username"), rs.getString("display_name"),
                rs.getString("given_name"), rs.getString("family_name"), rs.getString("employee_id"),
                rs.getString("department"), rs.getString("title"), rs.getString("location"),
                rs.getString("employee_type"), rs.getObject("manager_id", UUID.class), rs.getString("status"),
                rs.getString("source"), rs.getString("external_id"), rs.getString("console_role"),
                rs.getBoolean("has_password"), rs.getBoolean("mfa_enrolled"), rs.getInt("session_version"),
                rs.getObject("start_date", LocalDate.class), rs.getObject("end_date", LocalDate.class),
                ts(rs, "last_login_at"), ts(rs, "created_at"));
    }

    static Instant ts(ResultSet rs, String col) throws SQLException {
        var t = rs.getTimestamp(col);
        return t == null ? null : t.toInstant();
    }

    public boolean active() { return "ACTIVE".equals(status); }

    /** The value of an attribute that birthright rules and Conditional Access can match on. */
    public String attribute(String name) {
        return switch (name) {
            case "department" -> department;
            case "title" -> title;
            case "location" -> location;
            case "employeeType" -> employeeType;
            case "consoleRole" -> consoleRole;
            case "username" -> username;
            default -> null;
        };
    }
}
