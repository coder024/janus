package io.janus.lifecycle;

import io.janus.catalog.Grants;
import io.janus.governance.Requests;
import io.janus.identity.Directory.Attributes;
import io.janus.identity.Identity;
import io.janus.support.IntegrationTest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class LifecycleIT extends IntegrationTest {

    @Autowired BirthrightRules rules;
    @Autowired HrImport hr;
    @Autowired Requests requests;
    final List<UUID> createdRules = new ArrayList<>();

    @AfterEach
    void cleanRules() {
        createdRules.forEach(id -> rules.delete(id, TEST));
    }

    UUID rule(String department, UUID... entitlements) {
        UUID id = rules.save(null, unique("rule"), null, List.of(new BirthrightRules.Condition("department", "EQUALS", List.of(department))),
                true, List.of(entitlements), TEST).id();
        createdRules.add(id);
        return id;
    }

    List<UUID> held(Identity i) {
        return grants.activeFor(i.id()).stream().map(Grants.Grant::entitlementId).toList();
    }

    @Test
    void joinersGetTheirRolesAccessOnDayOne() {
        String dept = unique("Payments");
        App app = app("NORMAL", "viewer", "editor");
        rule(dept, app.ent("viewer"));

        Lifecycle.Joined j = lifecycle.join(new Attributes(unique("j") + "@test.example", "New Joiner", null, null, null, dept, "Analyst",
                null, "EMPLOYEE", null, null, null, null), "MANUAL", TEST);

        assertThat(j.identity().status()).isEqualTo("ACTIVE");
        assertThat(held(j.identity())).containsExactly(app.ent("viewer"));
        assertThat(grants.activeFor(j.identity().id()).getFirst().source()).isEqualTo("BIRTHRIGHT");
        assertThat(j.activationLink()).contains("/activate?token=");
    }

    @Test
    void futureJoinersWaitUntilTheirStartDate() {
        String dept = unique("Ops");
        App app = app("NORMAL", "viewer");
        rule(dept, app.ent("viewer"));
        Identity staged = lifecycle.join(new Attributes(unique("s") + "@test.example", "Soon", null, null, null, dept, null, null, "EMPLOYEE",
                null, LocalDate.now().plusDays(3), null, null), "MANUAL", TEST).identity();
        assertThat(staged.status()).isEqualTo("STAGED");
        assertThat(held(staged)).isEmpty();

        db.sql("UPDATE identities SET start_date = current_date WHERE id = ?").param(staged.id()).update();
        lifecycle.applyDates();
        assertThat(directory.get(staged.id()).status()).isEqualTo("ACTIVE");
        assertThat(held(staged)).containsExactly(app.ent("viewer"));
    }

    @Test
    void moversLoseTheOldRolesBirthrightAccessButKeepWhatTheyRequested() {
        String support = unique("Support"), finance = unique("Finance");
        App app = app("NORMAL", "support-desk", "ledger", "extra");
        rule(support, app.ent("support-desk"));
        rule(finance, app.ent("ledger"));
        Identity mover = lifecycle.join(new Attributes(unique("m") + "@test.example", "Mover", null, null, null, support, null, null,
                "EMPLOYEE", null, null, null, null), "MANUAL", TEST).identity();
        grant(mover, app.ent("extra"));

        lifecycle.update(mover.id(), new Attributes(null, null, null, null, null, finance, null, null, null, null, null, null, null), TEST);

        assertThat(held(mover)).containsExactlyInAnyOrder(app.ent("ledger"), app.ent("extra"));
        assertThat(db.sql("SELECT count(*) FROM audit_events WHERE action = 'lifecycle.mover' AND target_id = ?").param(mover.id().toString())
                .query(Long.class).single()).isEqualTo(1);
    }

    @Test
    void leaversLoseEverythingAndTheirPendingWorkMovesToTheirManager() {
        App app = app("NORMAL", "viewer", "editor");
        Identity boss = person("Eng", null);
        Identity leaver = person("Eng", boss.id());
        Identity report = person("Eng", leaver.id());
        grant(leaver, app.ent("viewer"));
        var group = directory.createGroup(unique("g"), null, "MANUAL", null, TEST);
        directory.addMember(group.id(), leaver.id(), TEST);
        var pendingForLeaver = requests.create(report.id(), report.id(), app.ent("editor"), "Need to edit the runbooks", null);
        var leaversOwn = requests.create(leaver.id(), leaver.id(), app.ent("editor"), "Need to edit the runbooks too", null);

        Lifecycle.Left left = lifecycle.leave(leaver.id(), "Resigned", TEST);

        assertThat(directory.get(leaver.id()).status()).isEqualTo("TERMINATED");
        assertThat(held(leaver)).isEmpty();
        assertThat(directory.groupNamesOf(leaver.id())).isEmpty();
        assertThat(left.grantsRevoked()).isEqualTo(1);
        assertThat(requests.get(leaversOwn.id()).status()).isEqualTo("CANCELLED");
        assertThat(requests.get(pendingForLeaver.id()).approvals().getFirst().approverId()).isEqualTo(boss.id());
        assertThat(left.directReports()).isEqualTo(1);
        assertThat(directory.checkPassword(leaver.id(), PASSWORD)).isTrue();   // the account is kept for the record, but can't sign in
        assertThat(browser().postJson("/api/session/login", java.util.Map.of("username", leaver.username(), "password", PASSWORD)).status()).isEqualTo(403);
    }

    @Test
    void contractorsAreOffboardedAfterTheirEndDate() {
        Identity c = person("Eng", null);
        db.sql("UPDATE identities SET employee_type = 'CONTRACTOR', end_date = current_date - 1 WHERE id = ?").param(c.id()).update();
        lifecycle.applyDates();
        assertThat(directory.get(c.id()).status()).isEqualTo("TERMINATED");
    }

    @Test
    void hrImportPreviewsThenAppliesJoinersMoversAndLeavers() {
        String dept = unique("Data"), other = unique("Legal");
        App app = app("NORMAL", "notebook");
        rule(dept, app.ent("notebook"));
        String emp = "E" + UUID.randomUUID().toString().substring(0, 6);
        String mgr = emp + "M", mov = emp + "V", lev = emp + "L";
        String header = "employee_id,email,first_name,last_name,department,title,location,employee_type,manager_employee_id,status,start_date,end_date\n";
        String first = header
                + mgr + "," + mgr.toLowerCase() + "@test.example,Maya,Rao," + dept + ",Lead,Pune,Employee,,Active,,\n"
                + mov + "," + mov.toLowerCase() + "@test.example,Vik,Das," + dept + ",Analyst,Pune,Employee," + mgr + ",Active,,\n"
                + lev + "," + lev.toLowerCase() + "@test.example,Lee,Sen," + dept + ",Analyst,Pune,Contractor," + mgr + ",Active,,\n";
        HrImport.Preview p1 = hr.preview(first, false);
        assertThat(p1.joiners()).isEqualTo(3);
        assertThat(directory.findByEmployeeId(mgr)).isEmpty();    // preview changes nothing

        HrImport.Run run1 = hr.apply(first, false, "first.csv", TEST);
        assertThat(run1.joiners()).isEqualTo(3);
        assertThat(run1.activationEmailed()).isEqualTo(3); // emailed, so no links for the administrator to pass on
        assertThat(run1.activationLinks()).isEmpty();
        Identity m = directory.findByEmployeeId(mgr).orElseThrow();
        Identity v = directory.findByEmployeeId(mov).orElseThrow();
        assertThat(v.managerId()).isEqualTo(m.id());
        assertThat(held(v)).containsExactly(app.ent("notebook"));

        String second = header
                + mgr + "," + mgr.toLowerCase() + "@test.example,Maya,Rao," + dept + ",Lead,Pune,Employee,,Active,,\n"
                + mov + "," + mov.toLowerCase() + "@test.example,Vik,Das," + other + ",Counsel,Pune,Employee," + mgr + ",Active,,\n"
                + lev + "," + lev.toLowerCase() + "@test.example,Lee,Sen," + dept + ",Analyst,Pune,Contractor," + mgr + ",Terminated,,\n"
                + "bad,not-an-email,X,Y," + dept + ",Z,,Employee,,Active,,\n";
        HrImport.Preview p2 = hr.preview(second, false);
        assertThat(p2.movers()).isEqualTo(1);
        assertThat(p2.leavers()).isEqualTo(1);
        assertThat(p2.unchanged()).isEqualTo(1);
        assertThat(p2.errors()).isEqualTo(1);

        HrImport.Run run2 = hr.apply(second, false, "second.csv", TEST);
        assertThat(run2.movers()).isEqualTo(1);
        assertThat(run2.leavers()).isEqualTo(1);
        assertThat(run2.errors()).hasSize(1);
        assertThat(held(directory.get(v.id()))).isEmpty();      // moved out of the department the rule covers
        assertThat(directory.findByEmployeeId(lev).orElseThrow().status()).isEqualTo("TERMINATED");
    }

    @Test
    void theSampleHrFileParses() throws Exception {
        String csv = new String(getClass().getResourceAsStream("/static/samples/hr-export.csv") == null
                ? java.nio.file.Files.readAllBytes(java.nio.file.Path.of("samples/hr-export.csv"))
                : getClass().getResourceAsStream("/static/samples/hr-export.csv").readAllBytes());
        assertThat(hr.parse(csv)).hasSize(22);
    }
}
