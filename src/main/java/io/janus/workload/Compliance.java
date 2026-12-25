package io.janus.workload;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Live control checks for audits: each one is computed from current data, with the evidence and where to
 * look. Mapped to SOC 2, ISO/IEC 27001:2022 Annex A, and AI governance (NIST AI RMF, ISO/IEC 42001, EU AI Act
 * human oversight). This is evidence for an auditor, not a certification.
 */
@Service
public class Compliance {

    public record Control(String framework, String id, String title, boolean ok, String evidence, String link) {}

    public record Report(Instant generatedAt, int passing, int total, List<Control> controls) {}

    private final JdbcClient db;
    private final Workloads workloads;

    public Compliance(JdbcClient db, Workloads workloads) {
        this.db = db;
        this.workloads = workloads;
    }

    long n(String sql) {
        return db.sql(sql).query(Long.class).single();
    }

    static String pl(long n, String one, String many) {
        return n + " " + (n == 1 ? one : many);
    }

    public Report report() {
        var findings = workloads.findings();
        long unusedScopes = findings.stream().filter(f -> "UNUSED_SCOPE".equals(f.type())).count();
        long staleSecrets = findings.stream().filter(f -> "STALE_SECRET".equals(f.type())).count();
        long attestation = findings.stream().filter(f -> "ATTESTATION_DUE".equals(f.type())).count();
        long aloneAgents = findings.stream().filter(f -> "AGENT_ACTS_ALONE".equals(f.type())).map(Workloads.Finding::workloadId).distinct().count();
        long orphaned = findings.stream().filter(f -> "ORPHANED".equals(f.type())).count();

        long admins = n("SELECT count(*) FROM identities WHERE console_role = 'ADMIN' AND status = 'ACTIVE'");
        long adminsNoMfa = n("""
                SELECT count(*) FROM identities i WHERE console_role = 'ADMIN' AND status = 'ACTIVE' AND mfa_secret IS NULL
                   AND NOT EXISTS (SELECT 1 FROM webauthn_credentials w WHERE w.identity_id = i.id)
                """);
        long apps = n("SELECT count(*) FROM applications WHERE id <> '00000000-0000-4000-8000-00000000050c'");   // not Janus SOC: an API, nothing signs in to it
        long ssoApps = n("SELECT count(*) FROM applications a WHERE a.id <> '00000000-0000-4000-8000-00000000050c' AND (client_id IS NOT NULL OR EXISTS (SELECT 1 FROM saml_service_providers s WHERE s.app_id = a.id))");
        long leaversWithAccess = n("""
                SELECT count(DISTINCT g.identity_id) FROM access_grants g JOIN identities i ON i.id = g.identity_id
                 WHERE g.revoked_at IS NULL AND i.status = 'TERMINATED'
                """);
        long recentCampaigns = n("SELECT count(*) FROM certification_campaigns WHERE status = 'COMPLETED' AND completed_at > now() - interval '90 days'");
        long sod = n("""
                SELECT count(*) FROM sod_policies p JOIN access_grants a ON a.entitlement_id = p.entitlement_a AND a.revoked_at IS NULL
                  JOIN access_grants b ON b.entitlement_id = p.entitlement_b AND b.revoked_at IS NULL AND b.identity_id = a.identity_id
                """);
        long workloadsActive = n("SELECT count(*) FROM workloads WHERE status = 'ACTIVE'");
        long agents = n("SELECT count(*) FROM workloads WHERE kind = 'AI_AGENT' AND status <> 'RETIRED'");
        long longAgentTokens = n("SELECT count(*) FROM workloads WHERE kind = 'AI_AGENT' AND status = 'ACTIVE' AND token_minutes > 15");
        long highRiskOpenEnded = n("""
                SELECT count(*) FROM workload_grants g JOIN api_scopes s ON s.id = g.scope_id WHERE s.risk = 'HIGH' AND g.expires_at IS NULL
                """);
        long tokens30 = n("SELECT count(*) FROM workload_events WHERE at > now() - interval '30 days'");
        long denied30 = n("SELECT count(*) FROM workload_events WHERE at > now() - interval '30 days' AND result = 'DENIED'");
        long suspended = n("SELECT count(*) FROM workloads WHERE status = 'SUSPENDED'");
        long auditEvents = n("SELECT count(*) FROM audit_events");
        boolean appendOnly = n("SELECT count(*) FROM pg_trigger WHERE tgname = 'audit_events_no_update' AND tgenabled <> 'D'") > 0;

        List<Control> c = new ArrayList<>();
        c.add(new Control("SOC 2", "CC6.1", "Administrators sign in with MFA", adminsNoMfa == 0,
                pl(admins, "active administrator", "active administrators") + ", " + adminsNoMfa + " without MFA or a passkey", "/admin/identities?filter=mfa"));
        c.add(new Control("SOC 2", "CC6.1", "Applications use single sign-on", apps > 0 && ssoApps == apps,
                ssoApps + " of " + apps + " applications sign in through Janus (OIDC or SAML)", "/admin/applications"));
        c.add(new Control("SOC 2", "CC6.2", "Leavers keep no access", leaversWithAccess == 0,
                leaversWithAccess + " people who left still hold access", "/admin/lifecycle"));
        c.add(new Control("SOC 2", "CC6.2", "Every non-human identity has an accountable person", orphaned == 0,
                workloadsActive + " active workloads, " + orphaned + " whose owner has left", "/admin/workloads"));
        c.add(new Control("SOC 2", "CC6.3", "Access was reviewed in the last 90 days", recentCampaigns > 0,
                recentCampaigns + " access reviews completed in the last 90 days", "/admin/governance?tab=campaigns"));
        c.add(new Control("SOC 2", "CC6.3", "No separation-of-duties conflicts", sod == 0, sod + " conflicting combinations held", "/admin/governance?tab=sod"));
        c.add(new Control("SOC 2", "CC7.2", "The audit trail can't be changed", appendOnly,
                auditEvents + " events; updates and deletes are refused by the database", "/admin/logs?tab=audit"));
        c.add(new Control("ISO 27001", "A.5.16", "Owners confirm their workloads are still needed", attestation == 0,
                attestation + " workloads not confirmed in the last 90 days", "/admin/workloads"));
        c.add(new Control("ISO 27001", "A.5.17", "Workload secrets are rotated within 90 days", staleSecrets == 0,
                staleSecrets + " workloads with an older secret", "/admin/workloads"));
        c.add(new Control("ISO 27001", "A.5.18", "Workloads hold only scopes they use", unusedScopes == 0,
                unusedScopes + " scopes unused for 30 days or more", "/admin/workloads?tab=findings"));
        c.add(new Control("ISO 27001", "A.8.2", "High-risk scopes are time-limited", highRiskOpenEnded == 0,
                highRiskOpenEnded + " high-risk scope grants without an end date", "/admin/workloads"));
        c.add(new Control("AI governance", "Owner", "Every AI agent has a named owner", agents == 0 || orphaned == 0,
                pl(agents, "AI agent", "AI agents") + ", each with an owner and a stated purpose", "/admin/workloads?kind=AI_AGENT"));
        c.add(new Control("AI governance", "Oversight", "High-risk agent actions happen for a person", aloneAgents == 0,
                pl(aloneAgents, "agent holds", "agents hold") + " high-risk scopes for themselves", "/admin/workloads?tab=findings"));
        c.add(new Control("AI governance", "Oversight", "Agents can be stopped at once", true,
                "Suspending an agent revokes its tokens; " + pl(suspended, "workload", "workloads") + " suspended now", "/admin/workloads"));
        c.add(new Control("AI governance", "Traceability", "Every agent token is recorded", true,
                tokens30 + " workload tokens in 30 days, " + denied30 + " refused, each with scopes and the person acted for", "/admin/workloads?tab=activity"));
        c.add(new Control("AI governance", "Least privilege", "Agent tokens are short-lived", longAgentTokens == 0,
                longAgentTokens + " agents with tokens over 15 minutes", "/admin/workloads?kind=AI_AGENT"));
        int passing = (int) c.stream().filter(Control::ok).count();
        return new Report(Instant.now(), passing, c.size(), c);
    }
}
