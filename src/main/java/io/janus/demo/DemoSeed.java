package io.janus.demo;

import io.janus.workload.Workloads;

import io.janus.access.ConditionalAccess;
import io.janus.access.ConditionalAccess.Conditions;
import io.janus.catalog.Catalog;
import io.janus.catalog.Grants;
import io.janus.catalog.Grants.GrantOptions;
import io.janus.common.Audit.Actor;
import io.janus.common.JanusProperties;
import io.janus.governance.Certifications;
import io.janus.governance.Requests;
import io.janus.governance.SeparationOfDuties;
import io.janus.identity.Directory;
import io.janus.identity.Directory.Attributes;
import io.janus.identity.Identity;
import io.janus.lifecycle.BirthrightRules;
import io.janus.lifecycle.BirthrightRules.Condition;
import io.janus.lifecycle.Lifecycle;
import io.janus.oidc.Clients;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.UUID;

/**
 * A sample company for demos (JANUS_DEMO_SEED=true, empty database only): TutorHub, a tutoring
 * marketplace, with its people, applications (including Kosh and Munim), birthright rules, Conditional
 * Access policies, separation-of-duties policies, two weeks of sign-in history, open requests and an
 * access review in progress. Everything except the history is created through the same services the
 * console uses, so the audit trail is real.
 */
@Component
@Order(2)
public class DemoSeed implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(DemoSeed.class);
    static final String DOMAIN = "tutorhub.example";

    private final JanusProperties props;
    private final JdbcClient db;
    private final Directory directory;
    private final Lifecycle lifecycle;
    private final Catalog catalog;
    private final Grants grants;
    private final BirthrightRules rules;
    private final ConditionalAccess ca;
    private final SeparationOfDuties sod;
    private final Requests requests;
    private final Certifications certifications;
    private final Clients clients;
    private final io.janus.common.Crypto crypto;

    private final io.janus.saml.Saml saml;
    private final Workloads workloads;
    private final io.janus.federation.Federation federation;

    public DemoSeed(JanusProperties props, JdbcClient db, Directory directory, Lifecycle lifecycle, Catalog catalog, Grants grants,
                    BirthrightRules rules, ConditionalAccess ca, SeparationOfDuties sod, Requests requests,
                    Certifications certifications, Clients clients, io.janus.common.Crypto crypto,
                    io.janus.saml.Saml saml, io.janus.federation.Federation federation, Workloads workloads) {
        this.workloads = workloads;
        this.saml = saml;
        this.federation = federation;
        this.props = props;
        this.db = db;
        this.directory = directory;
        this.lifecycle = lifecycle;
        this.catalog = catalog;
        this.grants = grants;
        this.rules = rules;
        this.ca = ca;
        this.sod = sod;
        this.requests = requests;
        this.certifications = certifications;
        this.clients = clients;
        this.crypto = crypto;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (!props.demoSeed()) return;
        // Janus SOC (the security events API) comes from a migration; any other application means the database is in use.
        if (db.sql("SELECT count(*) FROM applications WHERE id <> '00000000-0000-4000-8000-00000000050c'").query(Long.class).single() > 0) return;
        if (db.sql("SELECT count(*) FROM identities WHERE username LIKE '%@" + DOMAIN + "'").query(Long.class).single() > 0) {
            // An earlier version could stop half-way (out of memory, a restart) and leave part of the demo behind.
            log.error("Part of the TutorHub demo is already in this database but not all of it. Empty the database "
                    + "(drop and recreate it) and start again. Continuing without demo data.");
            return;
        }
        log.info("Seeding the TutorHub demo organisation");
        // All or nothing: if seeding stops for any reason, the database is left empty and the next start tries again.
        tx.executeWithoutResult(status -> seed());
    }

    @org.springframework.beans.factory.annotation.Autowired private org.springframework.transaction.support.TransactionTemplate tx;

    record Person(String key, String first, String last, String dept, String title, String location, String type, String manager) {}

    static final List<Person> PEOPLE = List.of(
            new Person("aarav", "Aarav", "Mehta", "Leadership", "Chief Executive Officer", "Bengaluru", "EMPLOYEE", null),
            new Person("priya", "Priya", "Nair", "Engineering", "Chief Technology Officer", "Bengaluru", "EMPLOYEE", "aarav"),
            new Person("rohan", "Rohan", "Kapoor", "Finance", "Chief Financial Officer", "Mumbai", "EMPLOYEE", "aarav"),
            new Person("sana", "Sana", "Qureshi", "Support", "Head of Support", "Bengaluru", "EMPLOYEE", "aarav"),
            new Person("kavya", "Kavya", "Iyer", "IT", "IT Administrator", "Bengaluru", "EMPLOYEE", "priya"),
            new Person("arjun", "Arjun", "Rao", "Engineering", "Staff Engineer", "Bengaluru", "EMPLOYEE", "priya"),
            new Person("meera", "Meera", "Pillai", "Engineering", "Senior Engineer", "Pune", "EMPLOYEE", "priya"),
            new Person("dev", "Dev", "Malhotra", "Engineering", "Software Engineer", "Bengaluru", "EMPLOYEE", "arjun"),
            new Person("ishaan", "Ishaan", "Bose", "Engineering", "Software Engineer", "Kolkata", "EMPLOYEE", "arjun"),
            new Person("nikhil", "Nikhil", "Verma", "Engineering", "Contract Engineer", "Remote", "CONTRACTOR", "arjun"),
            new Person("ananya", "Ananya", "Sharma", "Finance", "Finance Manager", "Mumbai", "EMPLOYEE", "rohan"),
            new Person("farhan", "Farhan", "Siddiqui", "Finance", "Payments Analyst", "Mumbai", "EMPLOYEE", "ananya"),
            new Person("lakshmi", "Lakshmi", "Krishnan", "Finance", "Credit Analyst", "Chennai", "EMPLOYEE", "ananya"),
            new Person("zoya", "Zoya", "Khan", "Support", "Support Lead", "Bengaluru", "EMPLOYEE", "sana"),
            new Person("kabir", "Kabir", "Singh", "Support", "Support Agent", "Delhi", "EMPLOYEE", "zoya"),
            new Person("tara", "Tara", "Menon", "Support", "Support Agent", "Kochi", "EMPLOYEE", "zoya"),
            new Person("vikram", "Vikram", "Joshi", "Support", "Support Agent", "Pune", "CONTRACTOR", "zoya"),
            new Person("neha", "Neha", "Gupta", "Sales", "Partnerships Manager", "Delhi", "EMPLOYEE", "aarav"),
            new Person("rahul", "Rahul", "Desai", "Sales", "Account Executive", "Mumbai", "EMPLOYEE", "neha"),
            new Person("aditi", "Aditi", "Banerjee", "Sales", "Account Executive", "Kolkata", "EMPLOYEE", "neha"));

    void seed() {
        Actor seed = Actor.of("demo-seed");
        Map<String, Identity> p = new HashMap<>();
        for (Person x : PEOPLE) {
            UUID manager = x.manager() == null ? null : p.get(x.manager()).id();
            Identity i = directory.create(new Attributes(x.key() + "@" + DOMAIN, x.first() + " " + x.last(), x.first(), x.last(),
                    "TH-" + (1000 + p.size() + 1), x.dept(), x.title(), x.location(), x.type(), manager,
                    LocalDate.now().minusDays(400 - p.size() * 9L), "nikhil".equals(x.key()) ? LocalDate.now().plusDays(45) : null, null),
                    "ACTIVE", "HR", seed);
            directory.setPassword(i.id(), props.demoPassword(), seed);
            p.put(x.key(), i);
        }
        // Most people have set up an authenticator (with secrets nobody knows; demo sign-ins that need MFA
        // are by people you enrol yourself). A few haven't, so the MFA report has something to show.
        for (var e : p.entrySet()) {
            if (List.of("kavya", "rahul", "vikram", "aditi", "nikhil").contains(e.getKey())) continue;
            db.sql("UPDATE identities SET mfa_secret = ?, mfa_enrolled_at = now() - interval '200 days' WHERE id = ?")
                    .params(crypto.encrypt(io.janus.auth.Totp.newSecret()), e.getValue().id()).update();
        }
        directory.setConsoleRole(p.get("kavya").id(), "ADMIN", seed);
        directory.setConsoleRole(p.get("rohan").id(), "AUDITOR", seed);

        // ---------------------------------------------------------------- groups
        var breakGlass = directory.createGroup("Break-glass accounts", "Emergency administrators, excluded from blocking policies", "MANUAL", null, seed);
        directory.addMember(breakGlass.id(), p.get("kavya").id(), seed);
        var oncall = directory.createGroup("Engineering on-call", "Current on-call rotation", "MANUAL", null, seed);
        for (String k : List.of("arjun", "meera", "dev")) directory.addMember(oncall.id(), p.get(k).id(), seed);
        var approvers = directory.createGroup("Finance approvers", "May approve refunds and payouts", "MANUAL", null, seed);
        for (String k : List.of("rohan", "ananya")) directory.addMember(approvers.id(), p.get(k).id(), seed);

        // ---------------------------------------------------------------- applications
        var kosh = catalog.createApp("Kosh", "Payments, payouts and seller advances", p.get("rohan").id(), "https://kosh.example.com/dashboard", "HIGH", seed);
        var munim = catalog.createApp("Munim", "AI operations desk for support, credit and on-call", p.get("sana").id(), "https://munim.example.com", "NORMAL", seed);
        var code = catalog.createApp("Code Host", "Source code, reviews and releases", p.get("priya").id(), "https://code.example.com", "HIGH", seed);
        var chat = catalog.createApp("Team Chat", "Company chat", p.get("kavya").id(), "https://chat.example.com", "NORMAL", seed);
        var payroll = catalog.createApp("Payroll", "Payslips, tax declarations and payroll runs", p.get("rohan").id(), "https://payroll.example.com", "HIGH", seed);
        var wiki = catalog.createApp("Engineering Wiki", "Runbooks and design docs", p.get("priya").id(), "https://wiki.example.com", "NORMAL", seed);
        var playground = catalog.createApp("Janus Playground", "Try single sign-on: signs you in and shows the tokens Janus issued",
                p.get("kavya").id(), "/playground", "NORMAL", seed);
        var samlPlayground = catalog.createApp("SAML Playground", "Try SAML sign-in: shows the signed assertion an application receives",
                p.get("kavya").id(), null, "NORMAL", seed);

        var koshViewer = catalog.createEntitlement(kosh.id(), "viewer", "Viewer", "See payments, sellers and balances", "LOW", true, "MANAGER", null, seed);
        var koshRefund = catalog.createEntitlement(kosh.id(), "refund-approver", "Refund approver", "Approve refunds to customers", "HIGH", true, "MANAGER_AND_OWNER", 90, seed);
        var koshPayout = catalog.createEntitlement(kosh.id(), "payout-operator", "Payout operator", "Run payouts to sellers", "HIGH", true, "MANAGER_AND_OWNER", 90, seed);
        var koshAdmin = catalog.createEntitlement(kosh.id(), "admin", "Administrator", "Manage API keys and settings", "HIGH", false, "MANAGER_AND_OWNER", null, seed);
        var munimSupport = catalog.createEntitlement(munim.id(), "support-agent", "Support desk", "Investigate tickets, propose refunds", "MEDIUM", true, "MANAGER", null, seed);
        var munimCredit = catalog.createEntitlement(munim.id(), "credit-analyst", "Credit desk", "Review advance applications", "MEDIUM", true, "MANAGER", null, seed);
        var munimOncall = catalog.createEntitlement(munim.id(), "oncall-engineer", "On-call desk", "Analyse incident logs", "LOW", true, "MANAGER", null, seed);
        var codeDev = catalog.createEntitlement(code.id(), "developer", "Developer", "Push branches and open reviews", "MEDIUM", true, "MANAGER", null, seed);
        var codeMaintainer = catalog.createEntitlement(code.id(), "maintainer", "Maintainer", "Merge to main and cut releases", "HIGH", true, "MANAGER_AND_OWNER", null, seed);
        var codeAdmin = catalog.createEntitlement(code.id(), "admin", "Organisation admin", "Manage repositories and members", "HIGH", false, "MANAGER_AND_OWNER", null, seed);
        var chatMember = catalog.createEntitlement(chat.id(), "member", "Member", null, "LOW", false, "NONE", null, seed);
        var payrollSelf = catalog.createEntitlement(payroll.id(), "self-service", "Self-service", "Payslips and declarations", "LOW", false, "NONE", null, seed);
        var payrollAdmin = catalog.createEntitlement(payroll.id(), "payroll-admin", "Payroll administrator", "Run payroll", "HIGH", true, "MANAGER_AND_OWNER", null, seed);
        var wikiReader = catalog.createEntitlement(wiki.id(), "reader", "Reader", null, "LOW", true, "NONE", null, seed);
        var wikiEditor = catalog.createEntitlement(wiki.id(), "editor", "Editor", null, "LOW", true, "MANAGER", null, seed);
        var pgUser = catalog.createEntitlement(playground.id(), "user", "User", null, "LOW", false, "NONE", null, seed);
        var samlUser = catalog.createEntitlement(samlPlayground.id(), "user", "User", null, "LOW", false, "NONE", null, seed);
        // Rampart, the privileged-access vault, signs people in through Janus; "roles" carries its role.
        var rampart = catalog.createApp("Rampart", "Vault for privileged passwords: checkout, approval and rotation", p.get("kavya").id(),
                "http://localhost:8095", "HIGH", seed);
        var rampartUser = catalog.createEntitlement(rampart.id(), "user", "Member", "Check out accounts in the safes you belong to", "MEDIUM", true, "MANAGER_AND_OWNER", null, seed);
        var rampartAdmin = catalog.createEntitlement(rampart.id(), "admin", "Administrator", "Create safes and decide who's in them", "HIGH", false, "MANAGER_AND_OWNER", null, seed);
        var rampartAuditor = catalog.createEntitlement(rampart.id(), "auditor", "Auditor", "Read everything except passwords", "LOW", false, "MANAGER_AND_OWNER", null, seed);

        String iss = props.issuer().replaceAll("/+$", "");
        clients.register(playground.id(), "janus-playground", false, List.of(iss + "/playground/callback"), List.of(iss + "/playground"), seed);
        saml.configure(samlPlayground.id(), io.janus.saml.SamlPlaygroundController.entityId(iss), iss + "/saml2/playground/acs", "EMAIL", seed);
        // An example of upstream sign-in, switched off: it needs a real Entra app registration to work.
        federation.save(null, "Microsoft", "MICROSOFT", "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/v2.0",
                "00000000-0000-0000-0000-000000000000", "replace-with-a-real-client-secret", List.of(DOMAIN), true, false, seed);
        clients.register(kosh.id(), "kosh", true, List.of("https://kosh.example.com/login/callback", "http://localhost:8081/login/callback"), null, seed);
        clients.register(munim.id(), "munim", true, List.of("https://munim.example.com/auth/callback", "http://localhost:8090/auth/callback"), null, seed);
        clients.register(code.id(), "code-host", true, List.of("https://code.example.com/oauth/callback"), null, seed);
        clients.register(rampart.id(), "rampart", true, List.of("http://localhost:8095/auth/callback"), null, seed);
        clients.register(payroll.id(), "payroll", true, List.of("https://payroll.example.com/sso/callback"), null, seed);

        // ---------------------------------------------------------------- policies
        ca.saveLocation(null, "Bengaluru office", List.of("203.0.113.0/24"), true, seed);
        ca.saveLocation(null, "Corporate VPN", List.of("198.51.100.0/24"), true, seed);
        ca.save(null, "Require MFA for administrators", "Anyone with a Janus console role of admin", "ON",
                new Conditions(null, null, List.of("ADMIN"), null, "CONSOLE", null, "ANY", null), "REQUIRE_MFA", seed);
        ca.save(null, "Require MFA for high-sensitivity apps", "Kosh, Code Host and Payroll", "ON",
                new Conditions(null, null, null, null, "HIGH_SENSITIVITY", null, "ANY", null), "REQUIRE_MFA", seed);
        ca.save(null, "Block high-risk sign-ins", "Password guessing or spraying in progress", "ON",
                new Conditions(null, List.of(breakGlass.id()), null, null, "ALL", null, "ANY", List.of("HIGH")), "BLOCK", seed);
        ca.save(null, "Require MFA for medium risk", "Trial: first sign-in from a new IP address", "REPORT_ONLY",
                new Conditions(null, null, null, null, "ALL", null, "ANY", List.of("MEDIUM")), "REQUIRE_MFA", seed);
        ca.save(null, "Contractors from trusted networks only", "Trial: see who this would block before turning it on", "REPORT_ONLY",
                new Conditions(null, null, null, List.of("CONTRACTOR"), "ALL", null, "UNTRUSTED", null), "BLOCK", seed);

        // ---------------------------------------------------------------- birthright
        rules.save(null, "Everyone", "Chat and the SSO playground for every person", List.of(new Condition("employeeType", "NOT_EQUALS", List.of("SERVICE"))),
                true, List.of(chatMember.id(), pgUser.id(), samlUser.id(), wikiReader.id()), seed);
        rules.save(null, "Employees", "Payroll self-service for employees (not contractors)", List.of(new Condition("employeeType", "EQUALS", List.of("EMPLOYEE"))),
                true, List.of(payrollSelf.id()), seed);
        rules.save(null, "Engineering", "Code, wiki editing and the on-call desk", List.of(new Condition("department", "EQUALS", List.of("Engineering"))),
                true, List.of(codeDev.id(), wikiEditor.id(), munimOncall.id()), seed);
        rules.save(null, "Finance", "Read-only Kosh and Munim's credit desk", List.of(new Condition("department", "EQUALS", List.of("Finance"))),
                true, List.of(koshViewer.id(), munimCredit.id()), seed);
        rules.save(null, "Support", "Munim's support desk and read-only Kosh", List.of(new Condition("department", "EQUALS", List.of("Support"))),
                true, List.of(munimSupport.id(), koshViewer.id()), seed);

        sod.create("Approve refunds and run payouts", "One person shouldn't both send money out and approve sending it", koshRefund.id(), koshPayout.id(), "BLOCK", seed);
        sod.create("Run payroll and approve refunds", "Payroll administrators don't approve customer refunds", payrollAdmin.id(), koshRefund.id(), "BLOCK", seed);
        sod.create("Write code and administer the organisation", "Developers shouldn't also manage repository permissions", codeDev.id(), codeAdmin.id(), "WARN", seed);

        rules.reconcileAll(seed);

        // ---------------------------------------------------------------- extra access
        Actor kavya = new Actor(p.get("kavya").id(), p.get("kavya").username());
        grants.grant(p.get("ananya").id(), koshRefund.id(), new GrantOptions("MANUAL", null, null, null, false), kavya);
        grants.grant(p.get("farhan").id(), koshPayout.id(), new GrantOptions("MANUAL", null, null, null, false), kavya);
        grants.grant(p.get("rohan").id(), koshAdmin.id(), GrantOptions.manual(), kavya);
        grants.grant(p.get("rohan").id(), payrollAdmin.id(), GrantOptions.manual(), kavya);
        grants.grant(p.get("arjun").id(), codeMaintainer.id(), GrantOptions.manual(), kavya);
        grants.grant(p.get("arjun").id(), codeAdmin.id(), GrantOptions.manual(), kavya);          // WARN conflict: shows as a violation
        grants.grant(p.get("priya").id(), codeAdmin.id(), GrantOptions.manual(), kavya);
        grants.grant(p.get("kavya").id(), koshAdmin.id(), GrantOptions.manual(), seed);
        grants.grant(p.get("zoya").id(), koshRefund.id(), new GrantOptions("REQUEST", null, null, Instant.now().plus(Duration.ofDays(5)), false), kavya);
        grants.grant(p.get("rahul").id(), koshViewer.id(), GrantOptions.manual(), kavya);       // left over from a past project
        grants.grant(p.get("kavya").id(), rampartAdmin.id(), GrantOptions.manual(), seed);
        grants.grant(p.get("rohan").id(), rampartAuditor.id(), GrantOptions.manual(), kavya);
        for (String k : List.of("priya", "arjun", "meera", "dev", "ishaan", "ananya", "farhan")) grants.grant(p.get(k).id(), rampartUser.id(), GrantOptions.manual(), kavya);

        // ---------------------------------------------------------------- requests in flight
        requests.create(p.get("kabir").id(), p.get("kabir").id(), koshRefund.id(),
                "Weekend support shift: I need to approve refunds for double-charged parents without waiting for Zoya.", 30);
        requests.create(p.get("dev").id(), p.get("dev").id(), codeMaintainer.id(),
                "I'm taking over release management for the payments service from Arjun next sprint.", null);
        var lakshmiReq = requests.create(p.get("lakshmi").id(), p.get("lakshmi").id(), munimSupport.id(),
                "Helping the support team with credit questions during the festive peak.", 14);
        requests.decide(lakshmiReq.id(), p.get("ananya").id(), true, "Fine for the peak season");
        var rahulReq = requests.create(p.get("rahul").id(), p.get("rahul").id(), payrollAdmin.id(),
                "I'd like to check commission calculations directly in payroll.", null);
        requests.decide(rahulReq.id(), p.get("neha").id(), false, "Finance shares commission reports with us; no payroll access needed");

        backdateHistory(p);
        certifications.create("Kosh access review", "APP_OWNER", kosh.id(), 14, true, kavya);
        certifications.create("Quarterly manager review", "MANAGER", null, 21, true, kavya);
        seedWorkloads(p, kosh.id(), munim.id(), code.id(), payroll.id(), koshRefund.id(), munimSupport.id(), codeMaintainer.id(), kavya);
        seedSecurity(p, rampart.id(), codeMaintainer.id(), kavya);
        log.info("Demo organisation ready. Sign in as kavya@{} (admin) or any person, password from JANUS_DEMO_PASSWORD", DOMAIN);
    }

    /** Two weeks of sign-ins, plus grant ages and usage, so reports and reviews have something to say. */
    void backdateHistory(Map<String, Identity> p) {
        Random r = new Random(42);
        db.sql("UPDATE access_grants SET granted_at = now() - (random() * interval '300 days') - interval '20 days'").update();
        db.sql("UPDATE access_grants SET last_used_at = now() - (random() * interval '20 days') WHERE source = 'BIRTHRIGHT'").update();
        // Rahul's leftover Kosh access: granted long ago, never used since.
        db.sql("""
                UPDATE access_grants SET granted_at = now() - interval '210 days', last_used_at = now() - interval '160 days'
                 WHERE identity_id = ? AND source = 'MANUAL'
                """).param(p.get("rahul").id()).update();
        db.sql("UPDATE access_grants SET last_used_at = now() - interval '2 days' WHERE identity_id IN (?, ?) AND source = 'MANUAL'")
                .params(p.get("ananya").id(), p.get("farhan").id()).update();
        // Aditi hasn't signed in for months.
        db.sql("UPDATE identities SET last_login_at = now() - interval '130 days' WHERE id = ?").param(p.get("aditi").id()).update();

        String[] apps = {"janus-playground", "kosh", "munim", "code-host", null};
        String[] office = {"203.0.113.24", "203.0.113.57", "203.0.113.90", "198.51.100.12"};
        String ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15";
        for (int day = 13; day >= 0; day--) {
            for (Identity i : p.values()) {
                if (i.username().startsWith("aditi")) continue;
                int n = r.nextInt(3);
                for (int k = 0; k < n; k++) {
                    Instant at = Instant.now().minus(Duration.ofDays(day)).minus(Duration.ofMinutes(r.nextInt(600)));
                    String ip = r.nextInt(5) == 0 ? "100.64." + r.nextInt(200) + "." + r.nextInt(250) : office[r.nextInt(office.length)];
                    String app = apps[r.nextInt(apps.length)];
                    if (r.nextInt(14) == 0) insertSignIn(i, app, ip, ua, "FAILURE", "Wrong username or password", "LOW", at.minusSeconds(40));
                    boolean mfa = !List.of("kavya", "rahul", "vikram", "aditi", "nikhil").contains(i.username().split("@")[0]);
                    String how = r.nextBoolean() ? "Single sign-on (existing session)" : mfa && r.nextBoolean() ? "Password and authenticator code" : "Password";
                    insertSignIn(i, app, ip, ua, "SUCCESS", how, "LOW", at);
                    db.sql("UPDATE identities SET last_login_at = greatest(coalesce(last_login_at, ?), ?) WHERE id = ?")
                            .params(Timestamp.from(at), Timestamp.from(at), i.id()).update();
                }
            }
        }
        // A password-spraying burst three days ago, blocked by policy after the first attempts.
        Instant spray = Instant.now().minus(Duration.ofDays(3)).minus(Duration.ofHours(5));
        String sprayIp = "45.142.120.77";
        int s = 0;
        for (Identity i : p.values()) {
            insertSignIn(i, "kosh", sprayIp, "python-requests/2.32", s < 12 ? "FAILURE" : "BLOCKED",
                    s < 12 ? "Wrong username or password" : "Blocked by Block high-risk sign-ins", s < 12 ? "LOW" : "HIGH", spray.plusSeconds(s * 7L));
            s++;
        }
        insertSignIn(p.get("rahul"), "kosh", "100.64.21.9", ua, "MFA_REQUIRED", "Required by Require MFA for high-sensitivity apps", "LOW",
                Instant.now().minus(Duration.ofHours(6)));
        insertSignIn(p.get("vikram"), "payroll", "100.64.88.3", ua, "NOT_ASSIGNED", "No access to Payroll", "LOW", Instant.now().minus(Duration.ofHours(30)));
    }

    /** Service accounts and AI agents, with a token history that shows least-privilege findings. */
    private void seedWorkloads(Map<String, Identity> p, UUID kosh, UUID munim, UUID code, UUID payroll, UUID koshRefund, UUID munimSupport,
                               UUID codeMaintainer, Actor by) {
        var payRead = workloads.createScope(kosh, "payments.read", "Look up payments and their status", "LOW", null, by);
        var refund = workloads.createScope(kosh, "refunds.create", "Refund a payment to the customer", "HIGH", koshRefund, by);
        var payoutsRead = workloads.createScope(kosh, "payouts.read", "Read payouts to sellers", "MEDIUM", null, by);
        var tickets = workloads.createScope(munim, "tickets.update", "Add notes and change ticket status", "LOW", munimSupport, by);
        var repoRead = workloads.createScope(code, "repos.read", "Read repositories", "LOW", null, by);
        var prWrite = workloads.createScope(code, "pull-requests.write", "Comment on and approve pull requests", "MEDIUM", null, by);
        var release = workloads.createScope(code, "releases.create", "Tag and publish releases", "HIGH", codeMaintainer, by);
        var payslips = workloads.createScope(payroll, "payslips.read", "Read payslips", "HIGH", null, by);

        var munimAgent = workloads.create(new Workloads.Input("Munim support agent", "AI_AGENT",
                "Answers parents' payment questions in Munim: looks up payments, adds notes to tickets and proposes refunds for the support agent to confirm",
                "PRODUCTION", p.get("sana").id(), p.get("zoya").id(), true, munim, "claude-sonnet-5-5", "MCP server in Munim", 5, null), by).workload();
        workloads.grant(munimAgent.id(), payRead.id(), "Looks up the payment the parent is asking about", null, by);
        workloads.grant(munimAgent.id(), tickets.id(), "Records what it found on the ticket", null, by);
        workloads.grant(munimAgent.id(), refund.id(), "Proposes refunds for double charges; only works for people allowed to refund", Instant.now().plus(Duration.ofDays(30)), by);

        var reviewer = workloads.create(new Workloads.Input("Code review agent", "AI_AGENT",
                "Reviews pull requests on payment services and leaves comments; a person merges", "PRODUCTION", p.get("arjun").id(), p.get("meera").id(),
                false, null, "claude-opus-5-5", "GitHub Actions", 5, null), by).workload();
        workloads.grant(reviewer.id(), prWrite.id(), "Leaves review comments", null, by);
        workloads.grant(reviewer.id(), repoRead.id(), "Reads code around the change", null, by);
        workloads.grant(reviewer.id(), release.id(), "Was going to cut releases after review (pilot)", Instant.now().plus(Duration.ofDays(20)), by);

        var reconciler = workloads.create(new Workloads.Input("Payout reconciler", "AI_AGENT",
                "Matches seller payouts with bank statements every night and flags differences to finance", "PRODUCTION", p.get("ananya").id(), null,
                false, null, "claude-haiku-5-5", "Nightly batch", 10, null), by).workload();
        workloads.grant(reconciler.id(), payoutsRead.id(), "Reads payouts to match with bank statements", null, by);
        workloads.grant(reconciler.id(), payRead.id(), "Reads the payments behind each payout", null, by);

        var releaseBot = workloads.create(new Workloads.Input("Release pipeline", "SERVICE", "Builds and publishes releases of the TutorHub apps from main",
                "PRODUCTION", p.get("arjun").id(), p.get("priya").id(), false, null, null, "Build server", 15, null), by).workload();
        workloads.grant(releaseBot.id(), repoRead.id(), "Checks out the code to build", null, by);
        workloads.grant(releaseBot.id(), release.id(), "Publishes the release once tests pass", Instant.now().plus(Duration.ofDays(60)), by);

        var payrollExport = workloads.create(new Workloads.Input("Payroll export to accounting", "INTEGRATION",
                "Sends monthly payslip totals to the accounting system", "PRODUCTION", p.get("rohan").id(), p.get("ananya").id(), false, null, null,
                "Accounting vendor", 15, null), by).workload();
        workloads.grant(payrollExport.id(), payslips.id(), "Reads payslip totals for the monthly journal", Instant.now().plus(Duration.ofDays(45)), by);

        var crm = workloads.create(new Workloads.Input("Old CRM sync", "INTEGRATION", "Synced parents to the CRM the sales team used until 2026",
                "PRODUCTION", p.get("neha").id(), null, false, null, null, "Vendor", 15, null), by).workload();
        workloads.grant(crm.id(), payRead.id(), "Read payment status for the CRM", null, by);
        workloads.suspend(crm.id(), "Vendor contract ended in November; retire once sales confirms", by);

        // History: when things were created, used and last confirmed.
        db.sql("UPDATE workloads SET created_at = now() - interval '120 days', attested_at = now() - interval '20 days' WHERE id = ?").param(munimAgent.id()).update();
        db.sql("UPDATE workloads SET created_at = now() - interval '60 days', attested_at = now() - interval '60 days' WHERE id = ?").param(reviewer.id()).update();
        db.sql("UPDATE workloads SET created_at = now() - interval '200 days', attested_at = now() - interval '130 days', secret_created_at = now() - interval '200 days', expires_at = now() + interval '9 days' WHERE id = ?").param(reconciler.id()).update();
        db.sql("UPDATE workloads SET created_at = now() - interval '300 days', attested_at = now() - interval '150 days', secret_created_at = now() - interval '160 days' WHERE id = ?").param(releaseBot.id()).update();
        db.sql("UPDATE workloads SET created_at = now() - interval '400 days', attested_at = now() - interval '40 days' WHERE id = ?").param(payrollExport.id()).update();
        db.sql("UPDATE workloads SET created_at = now() - interval '500 days' WHERE id = ?").param(crm.id()).update();
        db.sql("UPDATE workload_grants SET granted_at = now() - interval '50 days' WHERE workload_id IN (?, ?, ?)").params(reviewer.id(), releaseBot.id(), reconciler.id()).update();

        Random r = new Random(11);
        List<Identity> support = List.of(p.get("zoya"), p.get("kabir"), p.get("tara"), p.get("sana"));
        for (int d = 13; d >= 0; d--) {
            for (int k = 0; k < 6 + r.nextInt(9); k++) {
                Identity who = support.get(r.nextInt(support.size()));
                Instant at = Instant.now().minus(Duration.ofDays(d)).minus(Duration.ofMinutes(r.nextInt(600)));
                workloadEvent(munimAgent, "TOKEN_EXCHANGE", who.id(), List.of(payRead.name(), tickets.name()), "ISSUED", null, at);
                if (r.nextInt(7) == 0) {
                    boolean allowed = who == p.get("zoya");
                    workloadEvent(munimAgent, "TOKEN_EXCHANGE", who.id(), List.of(refund.name()), allowed ? "ISSUED" : "DENIED",
                            allowed ? null : who.displayName() + " isn't allowed " + refund.name() + ", so the agent can't do it for them", at.plusSeconds(40));
                }
            }
            for (int k = 0; k < 3 + r.nextInt(4); k++) {
                workloadEvent(reviewer, "CLIENT_CREDENTIALS", null, List.of(prWrite.name()), "ISSUED", null,
                        Instant.now().minus(Duration.ofDays(d)).minus(Duration.ofMinutes(r.nextInt(500))));
            }
            if (d % 7 == 2) workloadEvent(releaseBot, "CLIENT_CREDENTIALS", null, List.of(repoRead.name(), release.name()), "ISSUED", null,
                    Instant.now().minus(Duration.ofDays(d)).minus(Duration.ofHours(3)));
            workloadEvent(reconciler, "CLIENT_CREDENTIALS", null, List.of(payoutsRead.name(), payRead.name()), "ISSUED", null,
                    Instant.now().minus(Duration.ofDays(d)).minus(Duration.ofHours(20)));
        }
        workloadEvent(crm, "CLIENT_CREDENTIALS", null, List.of(payRead.name()), "DENIED", crm.name() + " is suspended: Vendor contract ended in November; retire once sales confirms",
                Instant.now().minus(Duration.ofDays(2)));
        db.sql("UPDATE workload_grants SET last_used_at = now() - interval '35 days', uses = 4 WHERE workload_id = ?").param(payrollExport.id()).update();
        db.sql("UPDATE workloads SET last_used_at = now() - interval '35 days' WHERE id = ?").param(payrollExport.id()).update();
    }

    private void workloadEvent(Workloads.Workload w, String grant, UUID person, List<String> scopes, String result, String reason, Instant at) {
        db.sql("""
                INSERT INTO workload_events (workload_id, client_id, grant_type, on_behalf_of, scopes, result, reason, ip, at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """).params(w.id(), w.clientId(), grant, person, scopes.toArray(new String[0]), result, reason, "10.20.0." + (w.name().length() % 50 + 10),
                Timestamp.from(at)).update();
        if ("ISSUED".equals(result)) {
            db.sql("UPDATE workloads SET last_used_at = greatest(coalesce(last_used_at, ?), ?) WHERE id = ?").params(Timestamp.from(at), Timestamp.from(at), w.id()).update();
            db.sql("""
                    UPDATE workload_grants g SET uses = uses + 1, last_used_at = greatest(coalesce(g.last_used_at, ?), ?)
                      FROM api_scopes s WHERE s.id = g.scope_id AND g.workload_id = ? AND s.name = ANY(?)
                    """).params(Timestamp.from(at), Timestamp.from(at), w.id(), scopes.toArray(new String[0])).update();
        }
    }

    // ================================================================== security operations
    @org.springframework.beans.factory.annotation.Autowired private io.janus.threat.Incidents incidents;
    @org.springframework.beans.factory.annotation.Autowired private io.janus.threat.Detections detections;
    @org.springframework.beans.factory.annotation.Autowired private io.janus.threat.Signals signals;
    @org.springframework.beans.factory.annotation.Autowired private org.springframework.security.crypto.password.PasswordEncoder encoder;
    @org.springframework.beans.factory.annotation.Value("${JANUS_DEMO_RAMPART_URL:}") private String rampartUrl;
    @org.springframework.beans.factory.annotation.Value("${JANUS_DEMO_RAMPART_FORWARDER_SECRET:}") private String forwarderSecret;

    /**
     * A week in the security operations centre: a resolved spraying attack, a resolved false alarm, and open
     * incidents at every stage, including one that links a risky sign-in to a password revealed in Rampart.
     */
    private void seedSecurity(Map<String, Identity> p, UUID rampartApp, UUID codeMaintainer, Actor kavya) {
        Instant now = Instant.now();
        // Rampart, if it's running alongside, hears about every sign-out and risk change below.
        if (rampartUrl != null && !rampartUrl.isBlank()) {
            String base = rampartUrl.replaceAll("/+$", "");
            signals.saveReceiver(null, "Rampart", rampartApp, base + "/ssf/events", base, true, kavya);
        }
        String ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36";

        // 1. The spraying burst from three days ago: blocked automatically, then resolved.
        Instant spray = now.minus(Duration.ofDays(3)).minus(Duration.ofHours(5));
        UUID sprayInc = raise("password_spray", new io.janus.threat.Incidents.Hit("password_spray", "IP", "45.142.120.77", "45.142.120.77", null, null,
                "45.142.120.77", "12 failed sign-ins across 12 accounts from 45.142.120.77 in 15 minutes",
                Map.of("accounts", 12, "failures", 12, "userAgents", List.of("python-requests/2.32"), "country", "NL")));
        db.sql("UPDATE blocked_ips SET created_at = ?, expires_at = ? WHERE ip = '45.142.120.77'")
                .params(ts(spray.plusSeconds(90)), ts(spray.plus(Duration.ofHours(24)))).update();
        incidents.assign(sprayInc, p.get("kavya").id(), kavya);
        incidents.setStatus(sprayInc, "RESOLVED", "TRUE_POSITIVE", "Credential-stuffing list from a public breach. No account signed in from the address; "
                + "the 12 targeted people were asked to check their passwords against the breach. Address reported to the hosting provider.", kavya);
        backdate(sprayInc, spray.plusSeconds(90), Duration.ofMinutes(7), Duration.ofSeconds(0), Duration.ofMinutes(140));

        // 2. Aditi back after months away: flagged, then confirmed with her manager.
        Instant aditiAt = now.minus(Duration.ofDays(6)).minus(Duration.ofHours(2));
        insertSignIn(p.get("aditi"), "kosh", "100.64.140.22", ua, "SUCCESS", "Password and authenticator code", "MEDIUM", aditiAt);
        UUID dormant = raise("dormant_account", hit("dormant_account", p.get("aditi"), "100.64.140.22",
                p.get("aditi").username() + " signed in for the first time in 130 days", Map.of("daysSincePrevious", 130)));
        incidents.setStatus(dormant, "RESOLVED", "BENIGN", "Back from sabbatical; Neha confirmed. Her stale access goes to this quarter's manager review.", kavya);
        backdate(dormant, aditiAt.plusSeconds(30), Duration.ofMinutes(55), null, Duration.ofHours(3));

        // 3. Impossible travel for Ishaan, 12 minutes ago: signed out everywhere automatically.
        country(p.get("ishaan"), "code-host", "203.0.113.57", ua, "IN", now.minus(Duration.ofMinutes(52)));
        country(p.get("ishaan"), "kosh", "185.220.101.33", "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0", "NL",
                now.minus(Duration.ofMinutes(12)));
        raise("impossible_travel", hit("impossible_travel", p.get("ishaan"), "185.220.101.33",
                p.get("ishaan").username() + " signed in from IN then NL 40 minutes later (7,083 km, 10,624 km/h)",
                Map.of("from", Map.of("country", "IN", "ip", "203.0.113.57"), "to", Map.of("country", "NL", "ip", "185.220.101.33"),
                        "distanceKm", 7083, "minutesApart", 40, "speedKmh", 10624)));

        // 4. Someone with Farhan's password keeps failing MFA; then Farhan's account reveals the bank password in Rampart.
        Identity farhan = p.get("farhan");
        for (int i = 0; i < 6; i++) {
            insertSignIn(farhan, "munim", "102.88.34.17", ua, "MFA_FAILED", "Wrong or reused code", "MEDIUM", now.minus(Duration.ofMinutes(46 - i)));
        }
        UUID farhanInc = raise("mfa_failures", hit("mfa_failures", farhan, "102.88.34.17",
                "6 failed MFA codes for " + farhan.username() + " after a correct password: their password is probably known",
                Map.of("mfaFailures", 6, "ips", List.of("102.88.34.17"))));
        backdate(farhanInc, now.minus(Duration.ofMinutes(40)), null, null, null);
        Instant reveal = now.minus(Duration.ofMinutes(9));
        rampartEvent(1, "checkout.requested", farhan.username(), "HDFC corporate banking", reveal.minusSeconds(240),
                Map.of("safe", "Finance systems", "reason", "Urgent vendor payment"));
        rampartEvent(2, "checkout.approved", p.get("ananya").username(), "203.0.113.24", "HDFC corporate banking", reveal.minusSeconds(120),
                Map.of("safe", "Finance systems", "holder", farhan.username()));
        rampartEvent(3, "secret.revealed", farhan.username(), "HDFC corporate banking", reveal, Map.of("safe", "Finance systems", "version", 3));
        long farhanNumber = incidents.get(farhanInc).number();
        raise("vault_reveal_while_risky", hit("vault_reveal_while_risky", farhan, "102.88.34.17",
                farhan.displayName() + " revealed the password for HDFC corporate banking while incident #" + farhanNumber + " about them is open",
                Map.of("account", "HDFC corporate banking", "safe", "Finance systems", "openIncident", "#" + farhanNumber, "revealedAt", reveal.toString())));

        // 5. A manual high-risk grant that skipped the request process: being looked at.
        Identity nikhil = p.get("nikhil");
        Identity priya = p.get("priya");
        grants.grant(nikhil.id(), codeMaintainer, Grants.GrantOptions.manual(), new Actor(priya.id(), priya.username()));
        db.sql("UPDATE access_grants SET granted_at = ? WHERE identity_id = ? AND entitlement_id = ?")
                .params(ts(now.minus(Duration.ofMinutes(125))), nikhil.id(), codeMaintainer).update();
        UUID priv = raise("privilege_outside_process", hit("privilege_outside_process", nikhil, null,
                "Priya Nair gave " + nikhil.username() + " high-risk access (Code Host / Maintainer) directly, without a request",
                Map.of("app", "Code Host", "entitlement", "Maintainer", "grantedBy", "Priya Nair")));
        incidents.assign(priv, p.get("kavya").id(), kavya);
        incidents.note(priv, "Asked Priya: Nikhil is covering releases during the freeze. Asked her to raise a time-limited request so the grant ends with it.", kavya);
        backdate(priv, now.minus(Duration.ofHours(2)), Duration.ofMinutes(18), null, null);

        // 6. The code review agent asking for permissions it doesn't have: nobody has looked yet.
        Workloads.Workload reviewer = workloads.list(null, null, null).stream().filter(w -> w.name().equals("Code review agent")).findFirst().orElseThrow();
        for (int i = 0; i < 9; i++) {
            db.sql("INSERT INTO workload_events (workload_id, client_id, grant_type, scopes, result, reason, ip, at) VALUES (?, ?, 'CLIENT_CREDENTIALS', ?, 'DENIED', ?, '10.20.0.27', ?)")
                    .params(reviewer.id(), reviewer.clientId(), new String[]{"code-host:releases.create"}, "Not granted: code-host:releases.create",
                            ts(now.minus(Duration.ofMinutes(320 - i * 3L)))).update();
        }
        UUID probe = raise("workload_scope_probing", new io.janus.threat.Incidents.Hit("workload_scope_probing", "WORKLOAD", reviewer.id().toString(),
                reviewer.name(), null, reviewer.id(), "10.20.0.27", reviewer.name() + " asked for scopes it doesn't hold 9 times in 10 minutes",
                Map.of("refused", 9, "reasons", List.of("Not granted: code-host:releases.create"), "kind", "AI_AGENT")));
        backdate(probe, now.minus(Duration.ofMinutes(295)), null, null, null);

        // 7. A Rampart account whose password keeps failing to rotate.
        Map<String, Object> failure = Map.of("safe", "Linux servers", "error", "can't connect to jobs-02.tutorhub.internal:22: no such host");
        rampartEvent(4, "account.rotation_failed", "rampart", "jobs-02 operator", now.minus(Duration.ofHours(3)), failure);
        rampartEvent(5, "account.rotation_failed", "rampart", "jobs-02 operator", now.minus(Duration.ofMinutes(170)), failure);
        UUID rot = raise("vault_rotation_failing", new io.janus.threat.Incidents.Hit("vault_rotation_failing", "ACCOUNT", "rampart:jobs-02 operator",
                "jobs-02 operator (Rampart)", null, null, null, "Rampart couldn't rotate the password for jobs-02 operator 2 times",
                Map.of("failures", 2, "lastError", "can't connect to jobs-02.tutorhub.internal:22: no such host", "safe", "Linux servers")));
        backdate(rot, now.minus(Duration.ofMinutes(168)), null, null, null);

        // Rampart sends its audit trail here as this workload.
        var forwarder = workloads.create(new Workloads.Input("Rampart event forwarder", "INTEGRATION",
                "Sends Rampart's privileged-access audit trail to Janus for threat detection and the SIEM feed", "PRODUCTION",
                p.get("kavya").id(), p.get("priya").id(), false, null, null, "Rampart", 5, null), kavya);
        workloads.grant(forwarder.workload().id(), UUID.fromString("00000000-0000-4000-8000-00000000050d"),
                "Rampart forwards checkouts, reveals and rotations so detections can correlate them with sign-in risk", null, kavya);
        if (forwarderSecret != null && !forwarderSecret.isBlank()) {
            // A fixed client id and the secret from the environment, so the demo Rampart can be configured ahead of time.
            db.sql("UPDATE oauth2_registered_client SET client_id = 'rampart-forwarder', client_secret = ? WHERE client_id = ?")
                    .params(encoder.encode(forwarderSecret), forwarder.workload().clientId()).update();
            db.sql("UPDATE workloads SET client_id = 'rampart-forwarder' WHERE id = ?").param(forwarder.workload().id()).update();
            log.info("Demo: Rampart sends events as client rampart-forwarder with the secret in JANUS_DEMO_RAMPART_FORWARDER_SECRET");
        }
    }

    private UUID raise(String rule, io.janus.threat.Incidents.Hit h) {
        return incidents.raise(detections.rule(rule), h).id();
    }

    private static io.janus.threat.Incidents.Hit hit(String rule, Identity who, String ip, String summary, Map<String, Object> evidence) {
        return new io.janus.threat.Incidents.Hit(rule, "IDENTITY", who.id().toString(), who.displayName(), who.id(), null, ip, summary, evidence);
    }

    /** Moves an incident and its records back in time: opened then, acknowledged, contained and resolved after those delays. */
    private void backdate(UUID id, Instant opened, Duration ack, Duration contain, Duration resolve) {
        db.sql("UPDATE incidents SET opened_at = ?, last_alert_at = ? WHERE id = ?").params(ts(opened), ts(opened), id).update();
        db.sql("UPDATE alerts SET at = ? WHERE incident_id = ?").params(ts(opened), id).update();
        if (ack != null) db.sql("UPDATE incidents SET acknowledged_at = ? WHERE id = ? AND acknowledged_at IS NOT NULL").params(ts(opened.plus(ack)), id).update();
        if (contain != null) db.sql("UPDATE incidents SET contained_at = ? WHERE id = ? AND contained_at IS NOT NULL").params(ts(opened.plus(contain)), id).update();
        if (resolve != null) db.sql("UPDATE incidents SET resolved_at = ? WHERE id = ? AND resolved_at IS NOT NULL").params(ts(opened.plus(resolve)), id).update();
        // Spread the timeline between opening and the last step, keeping its order.
        List<Long> events = db.sql("SELECT id FROM incident_events WHERE incident_id = ? ORDER BY id").param(id).query(Long.class).list();
        Duration span = resolve != null ? resolve : ack != null ? ack.plusMinutes(5) : Duration.ofMinutes(1);
        for (int k = 0; k < events.size(); k++) {
            long offset = events.size() == 1 ? 0 : span.toSeconds() * k / (events.size() - 1);
            db.sql("UPDATE incident_events SET at = ? WHERE id = ?").params(ts(opened.plusSeconds(offset)), events.get(k)).update();
        }
    }

    private void rampartEvent(int n, String type, String actor, String target, Instant at, Map<String, Object> details) {
        rampartEvent(n, type, actor, "rampart".equals(actor) ? null : "102.88.34.17", target, at, details);
    }

    private void rampartEvent(int n, String type, String actor, String ip, String target, Instant at, Map<String, Object> details) {
        db.sql("INSERT INTO external_events (source, external_id, type, actor, identity_id, ip, target, details, at) "
                        + "VALUES ('rampart', ?, ?, ?, (SELECT id FROM identities WHERE lower(username) = lower(?)), ?, ?, ?::jsonb, ?)")
                .params("demo-" + n, type, actor, actor, ip, target, tools.jackson.databind.json.JsonMapper.builder().build().writeValueAsString(details), ts(at)).update();
    }

    private void country(Identity i, String clientId, String ip, String ua, String country, Instant at) {
        insertSignIn(i, clientId, ip, ua, "SUCCESS", "Password and authenticator code", "LOW", at);
        db.sql("UPDATE sign_in_events SET country = ? WHERE id = (SELECT max(id) FROM sign_in_events WHERE identity_id = ?)").params(country, i.id()).update();
    }

    private static Timestamp ts(Instant i) {
        return Timestamp.from(i);
    }

    private void insertSignIn(Identity i, String clientId, String ip, String ua, String result, String reason, String risk, Instant at) {
        db.sql("""
                INSERT INTO sign_in_events (identity_id, username, client_id, ip, user_agent, result, reason, risk, at, method)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """).params(i.id(), i.username(), clientId, ip, ua, result, reason, risk, Timestamp.from(at),
                reason.startsWith("Single sign-on") ? "SSO" : "PASSWORD").update();
    }
}
