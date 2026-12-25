package io.janus.lifecycle;

import io.janus.common.ApiException;
import io.janus.common.Audit;
import io.janus.common.Audit.Actor;
import io.janus.identity.Directory;
import io.janus.identity.Directory.Attributes;
import io.janus.identity.Identity;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import tools.jackson.databind.json.JsonMapper;

import java.time.Clock;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * The HR system as the source of truth for who works here. An export (CSV) is compared with Janus
 * and turned into joiners, movers and leavers. Preview first; apply runs each change through Lifecycle,
 * so birthright access, deprovisioning and the audit trail follow automatically.
 *
 * Columns: employee_id, email, first_name, last_name, department, title, location, employee_type,
 *          manager_employee_id, status (Active | Terminated), start_date, end_date (YYYY-MM-DD)
 * With fullFile=true, people from HR who are missing from the file are treated as leavers.
 */
@Service
public class HrImport {

    static final List<String> REQUIRED = List.of("employee_id", "email", "first_name", "last_name", "department", "title");
    static final Set<String> TERMINATED = Set.of("terminated", "inactive", "left", "withdrawn");

    public record Change(int line, String employeeId, String username, String name, String action,
                         Map<String, String> changes, String error) {}

    public record Preview(List<Change> changes, int joiners, int movers, int leavers, int unchanged, int errors) {}

    public record Run(UUID id, int joiners, int movers, int leavers, int unchanged, List<Change> errors,
                      Map<String, String> activationLinks, int activationEmailed) {}

    record Row(int line, String employeeId, String email, String first, String last, String department, String title,
               String location, String employeeType, String managerEmployeeId, String status, LocalDate start, LocalDate end) {}

    private final Directory directory;
    private final Lifecycle lifecycle;
    private final JdbcClient db;
    private final Audit audit;
    private final JsonMapper json;
    private final Clock clock;

    public HrImport(Directory directory, Lifecycle lifecycle, JdbcClient db, Audit audit, JsonMapper json, Clock clock) {
        this.directory = directory;
        this.lifecycle = lifecycle;
        this.db = db;
        this.audit = audit;
        this.json = json;
        this.clock = clock;
    }

    public Preview preview(String csv, boolean fullFile) {
        List<Change> changes = plan(parse(csv), fullFile);
        return summarize(changes);
    }

    public Run apply(String csv, boolean fullFile, String fileName, Actor actor) {
        List<Row> rows = parse(csv);
        List<Change> plan = plan(rows, fullFile);
        Map<String, Row> byEmp = new HashMap<>();
        rows.forEach(r -> { if (r.employeeId() != null) byEmp.put(r.employeeId(), r); });
        Actor hr = new Actor(actor.id(), "hr-import (" + actor.name() + ")");
        List<Change> errors = new ArrayList<>(plan.stream().filter(c -> "ERROR".equals(c.action())).toList());
        Map<String, String> links = new LinkedHashMap<>(); // only for joiners Janus couldn't email
        int[] emailed = {0};
        int joiners = 0, movers = 0, leavers = 0, unchanged = 0;

        // Pass 1: joiners and movers, without managers (a manager may join in the same file).
        for (Change c : plan) {
            try {
                switch (c.action()) {
                    case "JOIN" -> {
                        Row r = byEmp.get(c.employeeId());
                        Lifecycle.Joined j = lifecycle.join(attributes(r, null), "HR", hr);
                        if (j.emailed()) emailed[0]++;
                        else links.put(j.identity().username(), j.activationLink());
                        joiners++;
                    }
                    case "MOVE" -> {
                        Row r = byEmp.get(c.employeeId());
                        Identity existing = directory.findByEmployeeId(c.employeeId()).orElseThrow();
                        lifecycle.update(existing.id(), attributes(r, null), hr);
                        movers++;
                    }
                    case "UNCHANGED" -> unchanged++;
                    default -> { }
                }
            } catch (RuntimeException e) {
                errors.add(new Change(c.line(), c.employeeId(), c.username(), c.name(), "ERROR", Map.of(), e.getMessage()));
            }
        }
        // Pass 2: managers, now that everyone exists. A manager change is a move (access can depend on it).
        for (Row r : rows) {
            if (r.managerEmployeeId() == null || TERMINATED.contains(r.status())) continue;
            Optional<Identity> who = directory.findByEmployeeId(r.employeeId());
            Optional<Identity> mgr = directory.findByEmployeeId(r.managerEmployeeId());
            if (who.isEmpty()) continue;
            if (mgr.isEmpty()) {
                errors.add(new Change(r.line(), r.employeeId(), r.email(), r.first() + " " + r.last(), "ERROR", Map.of(),
                        "Manager " + r.managerEmployeeId() + " isn't in the file or Janus"));
                continue;
            }
            if (!mgr.get().id().equals(who.get().managerId())) {
                try {
                    lifecycle.update(who.get().id(), new Attributes(null, null, null, null, null, null, null, null, null,
                            mgr.get().id(), null, null, null), hr);
                } catch (RuntimeException e) {
                    errors.add(new Change(r.line(), r.employeeId(), r.email(), null, "ERROR", Map.of(), e.getMessage()));
                }
            }
        }
        // Pass 3: leavers.
        for (Change c : plan) {
            if (!"LEAVE".equals(c.action())) continue;
            try {
                Identity existing = directory.findByEmployeeId(c.employeeId()).orElseThrow();
                lifecycle.leave(existing.id(), c.changes().getOrDefault("reason", "HR: terminated"), hr);
                leavers++;
            } catch (RuntimeException e) {
                errors.add(new Change(c.line(), c.employeeId(), c.username(), c.name(), "ERROR", Map.of(), e.getMessage()));
            }
        }
        UUID id = UUID.randomUUID();
        db.sql("""
                INSERT INTO hr_import_runs (id, file_name, joiners, movers, leavers, unchanged, errors, run_by)
                VALUES (?, ?, ?, ?, ?, ?, ?::jsonb, ?)
                """).params(id, fileName, joiners, movers, leavers, unchanged, json.writeValueAsString(errors), actor.id()).update();
        audit.record(actor, "hr_import.applied", "hr_import", id, fileName,
                Map.of("joiners", joiners, "movers", movers, "leavers", leavers, "errors", errors.size()));
        return new Run(id, joiners, movers, leavers, unchanged, errors, links, emailed[0]);
    }

    public record RunSummary(UUID id, String fileName, int joiners, int movers, int leavers, int unchanged, int errors,
                             String runBy, java.time.Instant at) {}

    public List<RunSummary> runs() {
        return db.sql("""
                SELECT r.id, r.file_name, r.joiners, r.movers, r.leavers, r.unchanged, jsonb_array_length(r.errors), i.display_name, r.created_at
                  FROM hr_import_runs r LEFT JOIN identities i ON i.id = r.run_by ORDER BY r.created_at DESC LIMIT 20
                """).query((rs, i) -> new RunSummary(rs.getObject(1, UUID.class), rs.getString(2), rs.getInt(3), rs.getInt(4),
                rs.getInt(5), rs.getInt(6), rs.getInt(7), rs.getString(8), rs.getTimestamp(9).toInstant())).list();
    }

    // ------------------------------------------------------------------ planning
    List<Change> plan(List<Row> rows, boolean fullFile) {
        List<Change> out = new ArrayList<>();
        Set<String> seenEmp = new HashSet<>(), seenEmail = new HashSet<>();
        Set<String> inFile = new HashSet<>();
        LocalDate today = LocalDate.now(clock);
        Set<String> fileEmployeeIds = new HashSet<>();
        rows.forEach(r -> { if (r.employeeId() != null) fileEmployeeIds.add(r.employeeId()); });
        for (Row r : rows) {
            String name = (Objects.toString(r.first(), "") + " " + Objects.toString(r.last(), "")).strip();
            String err = rowError(r, seenEmp, seenEmail);
            if (err != null) {
                out.add(new Change(r.line(), r.employeeId(), r.email(), name, "ERROR", Map.of(), err));
                continue;
            }
            inFile.add(r.employeeId());
            Optional<Identity> existing = directory.findByEmployeeId(r.employeeId());
            boolean terminated = TERMINATED.contains(r.status()) || r.end() != null && r.end().isBefore(today);
            if (existing.isEmpty()) {
                if (terminated) continue;   // never joined, already gone: nothing to do
                Optional<Identity> byEmail = directory.findByUsername(r.email());
                if (byEmail.isPresent()) {
                    out.add(new Change(r.line(), r.employeeId(), r.email(), name, "ERROR", Map.of(),
                            r.email() + " already belongs to someone with a different employee id"));
                    continue;
                }
                if (r.managerEmployeeId() != null && !fileEmployeeIds.contains(r.managerEmployeeId())
                        && directory.findByEmployeeId(r.managerEmployeeId()).isEmpty()) {
                    out.add(new Change(r.line(), r.employeeId(), r.email(), name, "ERROR", Map.of(),
                            "Manager " + r.managerEmployeeId() + " isn't in the file or Janus"));
                    continue;
                }
                Map<String, String> ch = new LinkedHashMap<>();
                ch.put("department", r.department());
                ch.put("title", r.title());
                if (r.start() != null && r.start().isAfter(today)) ch.put("starts", r.start().toString());
                out.add(new Change(r.line(), r.employeeId(), r.email(), name, "JOIN", ch, null));
                continue;
            }
            Identity i = existing.get();
            if (terminated) {
                if (!"TERMINATED".equals(i.status())) {
                    out.add(new Change(r.line(), r.employeeId(), i.username(), i.displayName(), "LEAVE",
                            Map.of("reason", "HR: " + (r.end() != null && r.end().isBefore(today) ? "end date " + r.end() : r.status())), null));
                } else {
                    out.add(new Change(r.line(), r.employeeId(), i.username(), i.displayName(), "UNCHANGED", Map.of(), null));
                }
                continue;
            }
            if ("TERMINATED".equals(i.status())) {
                out.add(new Change(r.line(), r.employeeId(), i.username(), i.displayName(), "ERROR", Map.of(),
                        "Marked active in HR but has left in Janus. Rehires need a new employee id or an administrator."));
                continue;
            }
            Map<String, String> ch = new LinkedHashMap<>();
            cmp(ch, "username", i.username(), r.email().toLowerCase(Locale.ROOT));
            cmp(ch, "department", i.department(), r.department());
            cmp(ch, "title", i.title(), r.title());
            cmp(ch, "location", i.location(), r.location());
            cmp(ch, "employeeType", i.employeeType(), r.employeeType());
            cmp(ch, "endDate", i.endDate() == null ? null : i.endDate().toString(), r.end() == null ? null : r.end().toString());
            if (r.managerEmployeeId() != null) {
                Identity current = i.managerId() == null ? null : directory.find(i.managerId()).orElse(null);
                if (current == null || !r.managerEmployeeId().equals(current.employeeId())) {
                    String incoming = directory.findByEmployeeId(r.managerEmployeeId()).map(Identity::displayName)
                            .orElseGet(() -> rows.stream().filter(x -> r.managerEmployeeId().equals(x.employeeId()))
                                    .map(x -> (x.first() + " " + x.last()).strip()).findFirst().orElse(r.managerEmployeeId()));
                    ch.put("manager", (current == null ? "-" : current.displayName()) + " -> " + incoming);
                }
            }
            out.add(new Change(r.line(), r.employeeId(), i.username(), i.displayName(), ch.isEmpty() ? "UNCHANGED" : "MOVE", ch, null));
        }
        if (fullFile) {
            for (Identity i : db.sql("SELECT " + Identity.COLUMNS + " FROM identities WHERE source = 'HR' AND status <> 'TERMINATED' AND employee_id IS NOT NULL")
                    .query(Identity::map).list()) {
                if (!inFile.contains(i.employeeId())) {
                    out.add(new Change(0, i.employeeId(), i.username(), i.displayName(), "LEAVE", Map.of("reason", "HR: missing from full export"), null));
                }
            }
        }
        return out;
    }

    private static void cmp(Map<String, String> out, String field, String current, String incoming) {
        if (incoming == null || incoming.isBlank()) return;
        if (!incoming.strip().equalsIgnoreCase(Objects.toString(current, ""))) {
            out.put(field, Objects.toString(current, "-") + " -> " + incoming.strip());
        }
    }

    private static String rowError(Row r, Set<String> seenEmp, Set<String> seenEmail) {
        if (r.employeeId() == null) return "employee_id is empty";
        if (r.email() == null || !r.email().matches("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$")) return "email is missing or not an email address";
        if (!seenEmp.add(r.employeeId())) return "employee_id " + r.employeeId() + " appears twice";
        if (!seenEmail.add(r.email().toLowerCase(Locale.ROOT))) return r.email() + " appears twice";
        if (r.employeeType() != null && !Set.of("EMPLOYEE", "CONTRACTOR").contains(r.employeeType())) {
            return "employee_type must be Employee or Contractor";
        }
        if (r.managerEmployeeId() != null && r.managerEmployeeId().equals(r.employeeId())) return "manager_employee_id is their own id";
        return null;
    }

    private Attributes attributes(Row r, UUID managerId) {
        return new Attributes(r.email(), (r.first() + " " + r.last()).strip(), r.first(), r.last(), r.employeeId(),
                r.department(), r.title(), r.location(), r.employeeType(), managerId, r.start(), r.end(), null);
    }

    List<Row> parse(String csv) {
        if (csv == null || csv.isBlank()) throw ApiException.badRequest("EMPTY_FILE", "The file is empty");
        List<List<String>> table = Csv.parse(csv);
        if (table.size() < 2) throw ApiException.badRequest("NO_ROWS", "The file has a header but no people");
        List<String> header = table.getFirst().stream().map(h -> h.strip().toLowerCase(Locale.ROOT).replace(' ', '_')).toList();
        for (String col : REQUIRED) {
            if (!header.contains(col)) throw ApiException.badRequest("MISSING_COLUMN", "The file needs a \"" + col + "\" column");
        }
        if (table.size() > 20_001) throw ApiException.badRequest("TOO_MANY_ROWS", "Import at most 20,000 people at a time");
        List<Row> rows = new ArrayList<>();
        for (int n = 1; n < table.size(); n++) {
            List<String> cells = table.get(n);
            Map<String, String> v = new HashMap<>();
            for (int c = 0; c < header.size() && c < cells.size(); c++) {
                String s = cells.get(c).strip();
                v.put(header.get(c), s.isEmpty() ? null : s);
            }
            String type = v.get("employee_type") == null ? null : v.get("employee_type").toUpperCase(Locale.ROOT);
            String status = v.get("status") == null ? "active" : v.get("status").toLowerCase(Locale.ROOT);
            rows.add(new Row(n + 1, v.get("employee_id"), v.get("email"), v.get("first_name"), v.get("last_name"), v.get("department"),
                    v.get("title"), v.get("location"), type, v.get("manager_employee_id"), status, date(v.get("start_date")), date(v.get("end_date"))));
        }
        return rows;
    }

    private static LocalDate date(String s) {
        if (s == null) return null;
        try {
            return LocalDate.parse(s);
        } catch (DateTimeParseException e) {
            throw ApiException.badRequest("INVALID_DATE", "\"" + s + "\" isn't a date like 2026-04-01");
        }
    }

    private static Preview summarize(List<Change> changes) {
        int j = 0, m = 0, l = 0, u = 0, e = 0;
        for (Change c : changes) {
            switch (c.action()) {
                case "JOIN" -> j++;
                case "MOVE" -> m++;
                case "LEAVE" -> l++;
                case "UNCHANGED" -> u++;
                default -> e++;
            }
        }
        return new Preview(changes, j, m, l, u, e);
    }
}
